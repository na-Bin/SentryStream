import os
import pickle
import numpy as np
import logging
from datetime import datetime, timedelta
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.svm import OneClassSVM
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.preprocessing import StandardScaler
from db_models import db, LogEntry, Anomaly, Alert

logger = logging.getLogger(__name__)

class AnomalyDetector:
    def __init__(self):
        self.models = {}
        self.vectorizer = None
        self.scaler = None
        self.model_path = 'models'
        
        # Create models directory if it doesn't exist
        os.makedirs(self.model_path, exist_ok=True)
    
    def load_models(self):
        """Load trained models from disk"""
        try:
            # Load TF-IDF vectorizer
            vectorizer_path = os.path.join(self.model_path, 'tfidf_vectorizer.pkl')
            if os.path.exists(vectorizer_path):
                with open(vectorizer_path, 'rb') as f:
                    self.vectorizer = pickle.load(f)
            
            # Load scaler
            scaler_path = os.path.join(self.model_path, 'scaler.pkl')
            if os.path.exists(scaler_path):
                with open(scaler_path, 'rb') as f:
                    self.scaler = pickle.load(f)
            
            # Load anomaly detection models
            model_files = {
                'isolation_forest': 'isolation_forest.pkl',
                'local_outlier_factor': 'local_outlier_factor.pkl',
                'one_class_svm': 'one_class_svm.pkl'
            }
            
            for model_name, filename in model_files.items():
                model_path = os.path.join(self.model_path, filename)
                if os.path.exists(model_path):
                    with open(model_path, 'rb') as f:
                        self.models[model_name] = pickle.load(f)
            
            if self.models:
                logger.info(f"Loaded {len(self.models)} anomaly detection models")
            else:
                logger.warning("No trained models found, training with existing data...")
                self.train_models()
                
        except Exception as e:
            logger.error(f"Error loading models: {e}")
            self.train_models()
    
    def train_models(self):
        """Train anomaly detection models with existing log data"""
        try:
            # Get training data from database
            logs = LogEntry.query.limit(10000).all()  # Use last 10k logs for training
            
            if len(logs) < 100:
                logger.warning("Insufficient data for training models (need at least 100 logs)")
                return
            
            # Prepare features
            messages = [log.message for log in logs]
            
            # Train TF-IDF vectorizer
            self.vectorizer = TfidfVectorizer(
                max_features=1000,
                stop_words='english',
                ngram_range=(1, 2),
                min_df=2
            )
            text_features = self.vectorizer.fit_transform(messages)
            
            # Create time-based features
            time_features = []
            for log in logs:
                hour = log.timestamp.hour
                day_of_week = log.timestamp.weekday()
                time_features.append([hour, day_of_week])
            
            time_features = np.array(time_features)
            
            # Combine features
            from scipy.sparse import hstack, csr_matrix
            combined_features = hstack([
                text_features,
                csr_matrix(time_features)
            ]).toarray()
            
            # Scale features
            self.scaler = StandardScaler()
            scaled_features = self.scaler.fit_transform(combined_features)
            
            # Train models
            self.models = {}
            
            # Isolation Forest
            iso_forest = IsolationForest(
                contamination='auto',
                random_state=42,
                n_estimators=100
            )
            iso_forest.fit(scaled_features)
            self.models['isolation_forest'] = iso_forest
            
            # Local Outlier Factor
            lof = LocalOutlierFactor(
                n_neighbors=20,
                contamination='auto',
                novelty=True
            )
            lof.fit(scaled_features)
            self.models['local_outlier_factor'] = lof
            
            # One-Class SVM
            svm = OneClassSVM(gamma='scale', nu=0.1)
            svm.fit(scaled_features)
            self.models['one_class_svm'] = svm
            
            # Save models
            self.save_models()
            
            logger.info(f"Successfully trained {len(self.models)} anomaly detection models with {len(logs)} log entries")
            
        except Exception as e:
            logger.error(f"Error training models: {e}")
    
    def save_models(self):
        """Save trained models to disk"""
        try:
            # Save TF-IDF vectorizer
            if self.vectorizer:
                with open(os.path.join(self.model_path, 'tfidf_vectorizer.pkl'), 'wb') as f:
                    pickle.dump(self.vectorizer, f)
            
            # Save scaler
            if self.scaler:
                with open(os.path.join(self.model_path, 'scaler.pkl'), 'wb') as f:
                    pickle.dump(self.scaler, f)
            
            # Save models
            for model_name, model in self.models.items():
                filename = f"{model_name}.pkl"
                with open(os.path.join(self.model_path, filename), 'wb') as f:
                    pickle.dump(model, f)
            
            logger.info("Models saved successfully")
            
        except Exception as e:
            logger.error(f"Error saving models: {e}")
    
    def retrain_models(self):
        """Retrain all models with latest data"""
        logger.info("Starting model retraining...")
        self.train_models()
    
    def detect_anomalies(self, log_entry):
        """Detect anomalies in a single log entry"""
        anomalies = []
        
        try:
            if not self.models or not self.vectorizer or not self.scaler:
                logger.warning("Models not loaded, skipping anomaly detection")
                return anomalies
            
            # Prepare features for this log
            text_features = self.vectorizer.transform([log_entry.message])
            
            hour = log_entry.timestamp.hour
            day_of_week = log_entry.timestamp.weekday()
            time_features = np.array([[hour, day_of_week]])
            
            # Combine features
            from scipy.sparse import hstack, csr_matrix
            combined_features = hstack([
                text_features,
                csr_matrix(time_features)
            ]).toarray()
            
            scaled_features = self.scaler.transform(combined_features)
            
            # Run each model
            for model_name, model in self.models.items():
                try:
                    if model_name == 'local_outlier_factor':
                        # LOF returns decision function values
                        score = model.decision_function(scaled_features)[0]
                        is_anomaly = score < 0
                    else:
                        # Isolation Forest and One-Class SVM
                        prediction = model.predict(scaled_features)[0]
                        is_anomaly = prediction == -1
                        
                        # Get anomaly score
                        if hasattr(model, 'decision_function'):
                            score = model.decision_function(scaled_features)[0]
                        else:
                            score = -1 if is_anomaly else 1
                    
                    if is_anomaly:
                        # Determine severity based on score
                        severity = self._calculate_severity(score, model_name)
                        
                        # Create anomaly record
                        anomaly = Anomaly(
                            log_entry=log_entry,
                            algorithm=model_name,
                            score=float(score),
                            severity=severity,
                            description=self._generate_description(log_entry, model_name, score)
                        )
                        
                        db.session.add(anomaly)
                        anomalies.append(anomaly)
                        
                        # Create alert if severity is high or critical
                        if severity in ['high', 'critical']:
                            alert = Alert(
                                anomaly=anomaly,
                                title=f"Security Anomaly Detected - {model_name.replace('_', ' ').title()}",
                                severity=severity,
                                status='open'
                            )
                            db.session.add(alert)
                
                except Exception as e:
                    logger.error(f"Error running {model_name}: {e}")
                    continue
            
            if anomalies:
                db.session.commit()
                logger.debug(f"Detected {len(anomalies)} anomalies in log {log_entry.id}")
            
        except Exception as e:
            logger.error(f"Error detecting anomalies: {e}")
            db.session.rollback()
        
        return anomalies
    
    def _calculate_severity(self, score, model_name):
        """Calculate severity based on anomaly score"""
        # Normalize scores to a common scale
        if model_name == 'isolation_forest':
            # Isolation Forest scores are typically between -1 and 1
            normalized_score = abs(score)
        elif model_name == 'local_outlier_factor':
            # LOF scores are negative for outliers
            normalized_score = abs(score) if score < 0 else 0
        elif model_name == 'one_class_svm':
            # One-Class SVM scores are typically negative for outliers
            normalized_score = abs(score) if score < 0 else 0
        else:
            normalized_score = abs(score)
        
        # Map to severity levels
        if normalized_score > 0.8:
            return 'critical'
        elif normalized_score > 0.6:
            return 'high'
        elif normalized_score > 0.4:
            return 'medium'
        else:
            return 'low'
    
    def _generate_description(self, log_entry, algorithm, score):
        """Generate human-readable description for anomaly"""
        descriptions = {
            'isolation_forest': f"Isolation Forest detected unusual patterns in log message. Score: {score:.3f}",
            'local_outlier_factor': f"Local Outlier Factor identified this log as significantly different from neighbors. Score: {score:.3f}",
            'one_class_svm': f"One-Class SVM flagged this log as anomalous behavior. Score: {score:.3f}"
        }
        
        base_desc = descriptions.get(algorithm, f"Anomaly detected by {algorithm}. Score: {score:.3f}")
        
        # Add context based on log content
        message_lower = log_entry.message.lower()
        if any(word in message_lower for word in ['failed', 'error', 'denied', 'unauthorized']):
            base_desc += " Log contains potential security-related keywords."
        
        if log_entry.level in ['ERROR', 'CRITICAL']:
            base_desc += f" Log level is {log_entry.level}, indicating potential issues."
        
        return base_desc

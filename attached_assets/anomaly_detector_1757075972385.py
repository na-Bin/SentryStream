import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.svm import OneClassSVM
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.preprocessing import StandardScaler
import joblib
import os
import logging
from datetime import datetime
from db_models import LogEntry, Anomaly, ModelConfig, db


class AnomalyDetector:
    def __init__(self):
        self.models = {}
        self.vectorizers = {}
        self.scalers = {}
        self.model_configs = {
            'isolation_forest': {
                'contamination': 0.05,
                'n_estimators': 100,
                'random_state': 42
            },
            'lof': {
                'n_neighbors': 20,
                'contamination': 0.05
            },
            'svm': {
                'kernel': 'rbf',
                'gamma': 'scale',
                'nu': 0.05
            }
        }
        self.load_models()

    def load_models(self):
        """Load pre-trained models from disk"""
        for algorithm in self.model_configs.keys():
            model_path = f"models/{algorithm}_model.pkl"
            vectorizer_path = f"models/{algorithm}_vectorizer.pkl"
            scaler_path = f"models/{algorithm}_scaler.pkl"

            if os.path.exists(model_path):
                try:
                    self.models[algorithm] = joblib.load(model_path)
                    logging.info(f"Loaded {algorithm} model")
                except Exception as e:
                    logging.error(f"Failed to load {algorithm} model: {e}")

            if os.path.exists(vectorizer_path):
                try:
                    self.vectorizers[algorithm] = joblib.load(vectorizer_path)
                    logging.info(f"Loaded {algorithm} vectorizer")
                except Exception as e:
                    logging.error(
                        f"Failed to load {algorithm} vectorizer: {e}")

            if os.path.exists(scaler_path):
                try:
                    self.scalers[algorithm] = joblib.load(scaler_path)
                    logging.info(f"Loaded {algorithm} scaler")
                except Exception as e:
                    logging.error(f"Failed to load {algorithm} scaler: {e}")

    def save_models(self):
        """Save trained models to disk"""
        os.makedirs("models", exist_ok=True)
        for algorithm in self.models.keys():
            try:
                joblib.dump(self.models[algorithm],
                            f"models/{algorithm}_model.pkl")
                if algorithm in self.vectorizers:
                    joblib.dump(
                        self.vectorizers[algorithm], f"models/{algorithm}_vectorizer.pkl")
                if algorithm in self.scalers:
                    joblib.dump(self.scalers[algorithm],
                                f"models/{algorithm}_scaler.pkl")
                logging.info(f"Saved {algorithm} model")
            except Exception as e:
                logging.error(f"Failed to save {algorithm} model: {e}")

    def extract_features(self, log_entries):
        """Extract features from log entries for ML analysis"""
        features = []
        text_features = []

        for entry in log_entries:
            # Numeric features
            feature_dict = entry.features if entry.features else {}

            numeric_features = [
                feature_dict.get('message_length', len(entry.message)),
                feature_dict.get('hour', entry.timestamp.hour),
                feature_dict.get('day_of_week', entry.timestamp.weekday()),
                feature_dict.get('is_error', 1 if entry.level in [
                                 'ERROR', 'CRITICAL'] else 0),
                feature_dict.get(
                    'is_warning', 1 if entry.level == 'WARNING' else 0),
                feature_dict.get(
                    'has_ip', 1 if self._contains_ip(entry.message) else 0),
                feature_dict.get('has_numbers', 1 if any(c.isdigit()
                                 for c in entry.message) else 0),
                feature_dict.get(
                    'entropy', self._calculate_entropy(entry.message))
            ]

            features.append(numeric_features)
            text_features.append(entry.message)

        return np.array(features), text_features

    def _contains_ip(self, text):
        """Check if text contains IP address pattern"""
        import re
        ip_pattern = r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
        return bool(re.search(ip_pattern, text))

    def _calculate_entropy(self, text):
        """Calculate Shannon entropy of text"""
        if not text:
            return 0

        prob = [float(text.count(c)) / len(text)
                for c in dict.fromkeys(list(text))]
        entropy = -sum([p * np.log2(p) for p in prob if p > 0])
        return entropy

    def train_models(self, log_entries, retrain=False):
        """Train anomaly detection models on log data"""
        if len(log_entries) < 50:
            logging.warning(
                "Not enough data to train models effectively (need at least 50 samples)")
            return False

        # Extract features
        numeric_features, text_features = self.extract_features(log_entries)

        # Train each algorithm
        for algorithm, config in self.model_configs.items():
            if algorithm in self.models and not retrain:
                continue

            try:
                logging.info(f"Training {algorithm} model...")

                # Prepare text features with TF-IDF
                vectorizer = TfidfVectorizer(
                    max_features=100, stop_words='english', lowercase=True)
                text_vectors = vectorizer.fit_transform(text_features)
                self.vectorizers[algorithm] = vectorizer

                # Combine numeric and text features
                combined_features = np.hstack(
                    [numeric_features, text_vectors.toarray()])

                # Scale features
                scaler = StandardScaler()
                scaled_features = scaler.fit_transform(combined_features)
                self.scalers[algorithm] = scaler

                # Train model
                if algorithm == 'isolation_forest':
                    model = IsolationForest(**config)
                elif algorithm == 'lof':
                    model = LocalOutlierFactor(**config, novelty=True)
                elif algorithm == 'svm':
                    model = OneClassSVM(**config)

                model.fit(scaled_features)
                self.models[algorithm] = model

                # Save model configuration to database
                model_config = ModelConfig(
                    algorithm=algorithm,
                    parameters=config,
                    model_path=f"models/{algorithm}_model.pkl",
                    training_samples=len(log_entries)
                )
                db.session.add(model_config)

                logging.info(
                    f"Successfully trained {algorithm} model on {len(log_entries)} samples")

            except Exception as e:
                logging.error(f"Failed to train {algorithm} model: {e}")

        # Save models to disk
        self.save_models()
        db.session.commit()

        return True

    def detect_anomalies(self, log_entries):
        """Detect anomalies in log entries using trained models"""
        if not log_entries:
            return []

        anomalies = []
        numeric_features, text_features = self.extract_features(log_entries)

        for algorithm in self.models.keys():
            try:
                model = self.models[algorithm]
                vectorizer = self.vectorizers.get(algorithm)
                scaler = self.scalers.get(algorithm)

                if not model or not vectorizer or not scaler:
                    logging.warning(
                        f"Missing components for {algorithm}, skipping...")
                    continue

                # Prepare features
                text_vectors = vectorizer.transform(text_features)
                combined_features = np.hstack(
                    [numeric_features, text_vectors.toarray()])
                scaled_features = scaler.transform(combined_features)

                # Predict anomalies
                if algorithm == 'lof':
                    predictions = model.predict(scaled_features)
                    scores = model.score_samples(scaled_features)
                else:
                    predictions = model.predict(scaled_features)
                    scores = model.decision_function(scaled_features)

                # Process results
                for i, (log_entry, prediction, score) in enumerate(zip(log_entries, predictions, scores)):
                    if prediction == -1:  # Anomaly detected
                        severity = self._calculate_severity(score, algorithm)
                        description = self._generate_description(
                            log_entry, algorithm, score)

                        anomaly = Anomaly(
                            log_entry_id=log_entry.id,
                            algorithm=algorithm,
                            score=float(score),
                            severity=severity,
                            description=description
                        )

                        anomalies.append(anomaly)

            except Exception as e:
                logging.error(
                    f"Error detecting anomalies with {algorithm}: {e}")

        return anomalies

    def _calculate_severity(self, score, algorithm):
        """Calculate severity based on anomaly score and algorithm"""
        if algorithm == 'isolation_forest':
            if score < -0.6:
                return 'critical'
            elif score < -0.4:
                return 'high'
            elif score < -0.2:
                return 'medium'
            else:
                return 'low'
        elif algorithm == 'lof':
            if score < -3:
                return 'critical'
            elif score < -2:
                return 'high'
            elif score < -1:
                return 'medium'
            else:
                return 'low'
        elif algorithm == 'svm':
            if score < -0.8:
                return 'critical'
            elif score < -0.6:
                return 'high'
            elif score < -0.4:
                return 'medium'
            else:
                return 'low'

        return 'medium'

    def _generate_description(self, log_entry, algorithm, score):
        """Generate human-readable description of the anomaly"""
        descriptions = {
            'isolation_forest': f"Isolation Forest detected unusual pattern in log from {log_entry.source}. "
            f"Score: {score:.3f}. Message: '{log_entry.message[:100]}...'",
            'lof': f"Local Outlier Factor identified anomalous behavior. "
            f"Score: {score:.3f}. This pattern is unusual compared to neighboring logs.",
            'svm': f"One-Class SVM detected deviation from normal patterns. "
            f"Score: {score:.3f}. Log shows characteristics not seen in training data."
        }

        return descriptions.get(algorithm, f"Anomaly detected by {algorithm} with score {score:.3f}")


# Global anomaly detector instance
detector = AnomalyDetector()

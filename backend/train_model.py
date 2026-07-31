import os
import random
from collections import Counter
from datetime import datetime
from pymongo import MongoClient
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score, confusion_matrix
import joblib

MONGO_URI = os.getenv('MONGO_URI', 'mongodb://localhost:27017/')
MODEL_FILENAME = 'classifier.joblib'
MODEL_PATH = os.path.join(os.path.dirname(__file__), MODEL_FILENAME)

# ---------------------------------------------------------------------------
# Classification: Normal (0) vs Suspicious (1)
# ---------------------------------------------------------------------------

CLASSES_MAPPING = {
    0: 'Normal',
    1: 'Suspicious'
}

LABEL_TO_CLASS = {
    'Normal': 0,
    'Suspicious': 1
}

# 9 request/response level features
FEATURE_NAMES = [
    'response_time',       # Latency in ms
    'status_code',         # HTTP status code (numeric)
    'response_size',       # Response payload size in KB
    'request_method',      # Encoded: GET=1, POST=2, PUT=3, DELETE=4, Other=5
    'timestamp',           # Seconds since midnight
    'request_frequency',   # Concurrent requests / min
    'success_failure',     # 1 = success (status < 400), 0 = failure
    'content_type',        # Encoded: application/json=1, text/plain=2, application/xml=3, Other=4
    'payload_signature'    # 1 = suspicious payload pattern detected, 0 = clean
]

METHOD_ENCODING = {'GET': 1, 'POST': 2, 'PUT': 3, 'DELETE': 4}
CONTENT_TYPE_ENCODING = {'application/json': 1, 'text/plain': 2, 'application/xml': 3}


def encode_method(method_str):
    return METHOD_ENCODING.get(str(method_str).upper(), 5)


def encode_content_type(ct_str):
    ct = str(ct_str).lower().split(';')[0].strip()
    return CONTENT_TYPE_ENCODING.get(ct, 4)


# ---------------------------------------------------------------------------
# Realistic Synthetic Data Generation (Overlapping Distributions)
# ---------------------------------------------------------------------------

def sample_features_for_class(label_index):
    """Generate a realistic synthetic feature vector with overlapping latency distributions."""
    label = CLASSES_MAPPING[label_index]
    timestamp = random.uniform(0, 86400)

    if label == 'Normal':
        pattern = random.choice(['fast_api', 'standard_api', 'heavy_aggregated', 'user_error'])

        if pattern == 'fast_api':
            status = 200
            return [
                random.uniform(10, 150),           # fast endpoint latency
                status,
                random.uniform(0.1, 10),           # small payload
                random.choice([1, 1, 2]),
                timestamp,
                random.randint(1, 30),             # low frequency
                1,                                 # success
                random.choice([1, 1, 2, 4]),
                0                                  # clean payload signature
            ]
        elif pattern == 'standard_api':
            status = random.choice([200, 200, 201])
            return [
                random.uniform(100, 600),          # standard latency
                status,
                random.uniform(5, 100),
                random.choice([1, 2, 3]),
                timestamp,
                random.randint(1, 50),
                1,
                random.choice([1, 1, 2, 3]),
                0
            ]
        elif pattern == 'heavy_aggregated':
            # High latency but COMPLETELY NORMAL (e.g. data reports, exports)
            status = 200
            return [
                random.uniform(700, 3500),         # high latency (overlaps into >800ms)
                status,
                random.uniform(200, 5000),         # large payload size
                random.choice([1, 2]),
                timestamp,
                random.randint(1, 20),             # low request frequency
                1,                                 # success status 200
                random.choice([1, 3]),
                0
            ]
        else:  # user_error
            # Client mistyped password or 404 resource
            status = random.choice([401, 404])
            return [
                random.uniform(50, 300),
                status,
                random.uniform(0.2, 5),
                random.choice([1, 2]),
                timestamp,
                random.randint(1, 3),              # normal low frequency
                0,                                 # failure status
                random.choice([1, 4]),
                0
            ]

    if label == 'Suspicious':
        pattern = random.choice([
            'fast_credential_stuffing', 'rate_limited_dos',
            'slowloris_exhaustion', 'payload_attack'
        ])

        if pattern == 'fast_credential_stuffing':
            # LOW latency attack! High frequency + repeated auth failures
            status = random.choice([401, 403])
            return [
                random.uniform(15, 180),           # LOW latency attack
                status,
                random.uniform(0.2, 5),
                random.choice([2, 2, 1]),
                timestamp,
                random.randint(100, 800),          # very high request frequency
                0,
                random.choice([1, 4]),
                random.choice([0, 1])
            ]
        elif pattern == 'rate_limited_dos':
            status = 429
            return [
                random.uniform(100, 1500),
                status,
                random.uniform(0.1, 10),
                random.choice([1, 2, 3]),
                timestamp,
                random.randint(150, 1000),         # extreme request frequency
                0,
                random.choice([1, 2]),
                0
            ]
        elif pattern == 'slowloris_exhaustion':
            status = random.choice([503, 504])
            return [
                random.uniform(1500, 8000),        # high latency + small response size
                status,
                random.uniform(0.1, 5),
                random.choice([1, 2, 3, 4]),
                timestamp,
                random.randint(20, 300),
                0,
                random.choice([1, 2, 3, 4]),
                0
            ]
        else:  # payload_attack
            status = random.choice([200, 500])
            return [
                random.uniform(30, 1200),
                status,
                random.uniform(0.5, 50),
                random.choice([1, 2, 3, 4]),
                timestamp,
                random.randint(5, 100),
                1 if status == 200 else 0,
                random.choice([1, 2, 3, 4]),
                1                                  # MALICIOUS payload signature flag
            ]

    return [0] * len(FEATURE_NAMES)


def build_synthetic_dataset(samples_per_class=600):
    X = []
    y = []
    for label_index in CLASSES_MAPPING:
        for _ in range(samples_per_class):
            X.append(sample_features_for_class(label_index))
            y.append(label_index)
    return X, y


# ---------------------------------------------------------------------------
# Model persistence helpers
# ---------------------------------------------------------------------------

def save_model(clf, model_path, classes_mapping):
    joblib.dump({'classifier': clf, 'classes': classes_mapping}, model_path)
    print(f"Saved trained model to {model_path}")


def normalize_document_keys(value):
    if isinstance(value, dict):
        return {
            str(k) if not isinstance(k, str) else k: normalize_document_keys(v)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [normalize_document_keys(item) for item in value]
    return value


def save_training_metadata(db, metadata):
    training_col = db['model_training_runs']
    metadata = normalize_document_keys(metadata)
    training_col.insert_one(metadata)
    print("Saved model training metadata in MongoDB collection 'model_training_runs'.")


# ---------------------------------------------------------------------------
# Build dataset from existing MongoDB request logs (if available)
# ---------------------------------------------------------------------------

def build_dataset_from_logs(db):
    logs_col = db['requestlogs']
    X = []
    y = []

    for log in logs_col.find({}):
        class_idx = LABEL_TO_CLASS.get(log.get('prediction', 'Normal'))
        if class_idx is None:
            continue

        feature_vector = [
            float(log.get('response_time', log.get('latency', 0)) or 0),
            int(log.get('status_code', 200) or 200),
            float(log.get('response_size', 0) or 0),
            int(log.get('request_method', 1) or 1),
            float(log.get('timestamp', 0) or 0),
            int(log.get('request_frequency', 1) or 1),
            int(log.get('success_failure', 1) or 1),
            int(log.get('content_type', 1) or 1),
            int(log.get('payload_signature', 0) or 0),
        ]
        X.append(feature_vector)
        y.append(class_idx)

    return X, y


def build_training_dataset(db):
    X_real, y_real = build_dataset_from_logs(db)
    if len(X_real) >= 30:
        print(f"Training from {len(X_real)} real request log(s) in MongoDB...")
        return X_real, y_real, 'mongodb_requestlogs'

    print("Not enough request logs found. Generating realistic synthetic dataset...")
    X_synth, y_synth = build_synthetic_dataset(samples_per_class=600)
    return X_synth, y_synth, 'synthetic_fallback'


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

def main():
    client = MongoClient(MONGO_URI)
    db = client['api_monitoring']

    X, y, source = build_training_dataset(db)

    if len(X) >= 10 and len(set(y)) >= 2 and min(Counter(y).values()) >= 2:
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.25, stratify=y, random_state=42
        )
        eval_y_true = y_test
    else:
        X_train, X_test, y_train, y_test = X, X, y, y
        eval_y_true = y

    # Regularized Random Forest Classifier to prevent threshold memorization
    clf = RandomForestClassifier(
        n_estimators=200,
        max_depth=12,
        min_samples_split=4,
        min_samples_leaf=2,
        random_state=42
    )
    clf.fit(X_train, y_train)

    y_pred = clf.predict(X_test)
    accuracy = accuracy_score(eval_y_true, y_pred)
    cm = confusion_matrix(eval_y_true, y_pred)
    class_labels = [CLASSES_MAPPING[i] for i in sorted(set(y))]
    report = classification_report(eval_y_true, y_pred, target_names=class_labels)

    # Feature Importance Breakdown
    importances = clf.feature_importances_
    feature_importance_dict = {
        name: float(round(imp, 4)) for name, imp in zip(FEATURE_NAMES, importances)
    }

    classes_mapping = {class_idx: CLASSES_MAPPING[class_idx] for class_idx in sorted(set(y))}
    save_model(clf, MODEL_PATH, classes_mapping)

    training_metadata = {
        'trained_at': datetime.utcnow(),
        'model_path': MODEL_PATH,
        'feature_names': FEATURE_NAMES,
        'classes_mapping': classes_mapping,
        'feature_importances': feature_importance_dict,
        'training_source': source,
        'samples_per_class': 600 if source == 'synthetic_fallback' else None,
        'total_samples': len(X),
        'accuracy': float(round(accuracy, 4)),
        'confusion_matrix': cm.tolist(),
        'classification_report': report,
        'mongo_uri': MONGO_URI,
        'notes': (
            'Retrained Random Forest model with 9 features including payload_signature '
            'and overlapping latency distributions to eliminate hard threshold bias.'
        )
    }

    save_training_metadata(db, training_metadata)
    print(f"\n================ MODEL TRAINING REPORT ================")
    print(f"Training completed. Overall Accuracy: {accuracy:.4f}")
    print("\nFeature Importances Breakdown:")
    for feat, imp in sorted(feature_importance_dict.items(), key=lambda x: x[1], reverse=True):
        print(f" - {feat:20s}: {imp:.4f}")
    print("\nConfusion Matrix:")
    print(cm)
    print("\nClassification Report:")
    print(report)


if __name__ == '__main__':
    main()

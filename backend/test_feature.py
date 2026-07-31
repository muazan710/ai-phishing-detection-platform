from utils.feature_extractor import extract_features

url = "https://secure-login-paypal.com/account/verify?id=123"

features = extract_features(url)

for key, value in features.items():
    print(f"{key}: {value}")
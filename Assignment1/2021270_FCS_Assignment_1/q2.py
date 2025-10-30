import json
import hmac
import base64
import string
import hashlib
import itertools
from tqdm import tqdm 

def decode_url(input_str):
    if len(input_str)%4 != 0:
        input_str += "=" * (4-(len(input_str)%4))  # Add missing padding
    decoded_output = base64.urlsafe_b64decode(input_str)
    return decoded_output

def verify_jwt(token, secret):
    supported_algos = {"HS256": hashlib.sha256, "HS512": hashlib.sha512}
    try:
        jwt_parts = token.split('.')
        if len(jwt_parts) != 3:
            raise ValueError("Invalid JWT format. Expected three parts: header, payload, and signature.")
        header_b64, payload_b64, signature_b64 = jwt_parts

        header = json.loads(decode_url(header_b64))         # decoding header
        payload = json.loads(decode_url(payload_b64))       # decoding payload
        algo = header.get("alg")
        if algo not in supported_algos:
            raise ValueError(f"Unsupported algorithm: {algo}")

        signing_input = f"{header_b64}.{payload_b64}".encode()
        computed_signature = hmac.new(secret.encode(), signing_input, supported_algos[algo]).digest()
        computed_signature_b64 = base64.urlsafe_b64encode(computed_signature).decode().rstrip("=")      # computed signature in Base64 URL-safe format
        if computed_signature_b64 != signature_b64:                                                     # verify if computed signature matches given signature
            raise ValueError("Invalid signature. JWT verification failed.")
        return payload  # return decoded payload if verification is successful

    except Exception as e:
        raise ValueError(f"JWT verification failed: {e}")


# using the hint for charset for optimization
def brute_force_secret(jwt_token, length=5):
    charset = string.ascii_lowercase + string.digits            # lowercase-alphanumeric-length-5 due to hint 
    total_attempts = len(charset) ** length                     # Total number of possible combinations
    print(f"Total possible combinations: {total_attempts}")     # i.e. 36^5 (as 26 letters and 10 numbers combinations)

    for candidate in tqdm(itertools.product(charset, repeat=length), total=total_attempts, desc="Brute-forcing the secret"):
        secret = ''.join(candidate)
        try:
            payload = verify_jwt(jwt_token, secret)
            print(f"\nSecret found: {secret}")
            return secret
        except ValueError:
            continue

    print("Secret not found")
    return None

def create_modified_jwt(token, secret):
    header_b64, payload_b64, _ = token.split('.')
    payload = json.loads(decode_url(payload_b64))
    payload["role"] = "admin"

    new_payload_b64 = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip('=')
    new_signature = hmac.new(secret.encode(), f"{header_b64}.{new_payload_b64}".encode(), hashlib.sha256).digest()
    new_signature_b64 = base64.urlsafe_b64encode(new_signature).decode().rstrip('=')

    return f"{header_b64}.{new_payload_b64}.{new_signature_b64}"

if __name__ == "__main__":
    jwt_token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJmY3MtYXNzaWdubWVudC0xIiwiaWF0IjoxNTE2MjM5MDIyLCJleHAiOjE2NzI1MTE0MDAsInJvbGUiOiJ1c2VyIiwiZW1haWwiOiJhcnVuQGlpaXRkLmFjLmluIiwiaGludCI6Imxvd2VyY2FzZS1hbHBoYW51bWVyaWMtbGVuZ3RoLTUifQ.LCIyPHqWAVNLT8BMXw8_69TPkvabp57ZELxpzom8FiI"
    header_b64, payload_b64, signature_b64 = jwt_token.split('.')
    header = json.loads(decode_url(header_b64))
    payload = json.loads(decode_url(payload_b64))
    print(f"Decoding Original JWT Token:\n")
    print(f"Header: {header} \nPayload: {payload}")
    secret = brute_force_secret(jwt_token)

    if secret:
        new_jwt = create_modified_jwt(jwt_token, secret)
        print("\nModified JWT:", new_jwt)

    print(verify_jwt(new_jwt, secret))

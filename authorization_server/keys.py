import json
import os
from datetime import datetime, timedelta, timezone
from functools import lru_cache

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import BestAvailableEncryption, pkcs12
from cryptography.x509.oid import NameOID
from jwt.algorithms import RSAAlgorithm

from .config import Settings, get_settings


class KeyManager:
    """Загрузка/генерация RSA-пары и публикация открытого ключа в формате JWK."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self._private_key = self._load_or_create_private_key()
        self._public_key = self._private_key.public_key()
        self._jwk = self._build_public_jwk()

    @property
    def private_key(self):
        return self._private_key

    @property
    def public_key(self):
        return self._public_key

    @property
    def kid(self) -> str:
        return self.settings.key_id

    def jwks(self) -> dict:
        return {"keys": [self._jwk]}

    def _load_or_create_private_key(self):
        path = self.settings.keystore_path
        password = self.settings.keystore_password.get_secret_value().encode("utf-8")

        if path.exists():
            data = path.read_bytes()
            try:
                private_key, certificate, _ = pkcs12.load_key_and_certificates(
                    data, password
                )
            except Exception as exc:
                raise RuntimeError(
                    f"Не удалось открыть PKCS#12 хранилище ключа {path}. "
                    "Проверьте AUTH_KEYSTORE_PASSWORD."
                ) from exc
            if private_key is None:
                raise RuntimeError("В PKCS#12 хранилище отсутствует закрытый ключ")
            return private_key

        path.parent.mkdir(parents=True, exist_ok=True)
        # RSA 3072 бит (CWE-326 Inadequate Encryption Strength): 2048 бит допустимы
        # только для поддержки унаследованных ключей (находка Semgrep).
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)

        subject = x509.Name(
            [x509.NameAttribute(NameOID.COMMON_NAME, "lab5-authorization-server")]
        )
        now = datetime.now(timezone.utc)
        certificate = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(private_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=3650))
            .sign(private_key, hashes.SHA256())
        )
        p12_bytes = pkcs12.serialize_key_and_certificates(
            name=b"lab5-authorization-server",
            key=private_key,
            cert=certificate,
            cas=None,
            encryption_algorithm=BestAvailableEncryption(password),
        )
        path.write_bytes(p12_bytes)
        if os.name != "nt":
            path.chmod(0o600)
        return private_key

    def _build_public_jwk(self) -> dict:
        jwk = json.loads(RSAAlgorithm.to_jwk(self._public_key))
        jwk.pop("key_ops", None)
        jwk.update({"kid": self.kid, "use": "sig", "alg": "RS256"})
        return jwk


@lru_cache
def get_key_manager() -> KeyManager:
    return KeyManager(get_settings())

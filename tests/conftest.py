from __future__ import annotations
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key
from cpatreaper.config import Settings
from cpatreaper.demo import initialize
from cpatreaper.domain import Credential, SafetyError
from cpatreaper.security import sign
from cpatreaper.store import Store

class MemoryProvider:

    def __init__(self, credentials: list[Credential]):
        self.credentials = list(credentials)
        self.calls: list[int] = []
        self.inventories = 0
        self.fail_inventory = False
        self.fail_revoke = False
        self.remove_on_revoke = True
        self.close_called = False

    def inventory(self) -> list[Credential]:
        self.inventories += 1
        if self.fail_inventory:
            raise SafetyError('synthetic_inventory_failure')
        return list(self.credentials)

    def revoke(self, credential: Credential) -> str:
        self.calls.append(credential.credential_id)
        if self.fail_revoke:
            raise SafetyError('synthetic_uncertain_outcome')
        if self.remove_on_revoke:
            self.credentials = [item for item in self.credentials if item.identity() != credential.identity()]
        return 'SYNTHETIC-REQUEST-ID'

    def close(self) -> None:
        self.close_called = True

@dataclass
class Lab:
    path: Path
    settings: Settings
    store: Store
    policy: dict[str, Any]
    provider: MemoryProvider

    def signatures(self, document: dict[str, Any]) -> list[dict[str, str]]:
        return [sign(document, role, str(self.path / (role + '.pem'))) for role in ('cyber', 'platform')]

    def update_settings(self, **updates: Any) -> Settings:
        self.settings = self.settings.model_copy(update=updates)
        self.store.settings = self.settings
        return self.settings

@pytest.fixture
def lab(tmp_path):
    path = tmp_path / 'lab'
    initialize(path)
    settings = Settings.load(str(path / 'config.json'))
    store = Store(settings)
    credentials = [Credential.model_validate(item) for item in json.loads((path / 'credentials.json').read_text())]
    yield Lab(path, settings, store, json.loads((path / 'policy.json').read_text()), MemoryProvider(credentials))
    store.close()

@pytest.fixture(scope='session')
def rsa_key():
    return generate_private_key(public_exponent=65537, key_size=2048)

@pytest.fixture
def cloud_settings(tmp_path, rsa_key):
    path = tmp_path / 'app.pem'
    path.write_bytes(rsa_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return Settings(environment='cloud-test', enterprise='enterprise-test', mode='cloud_saml', app_id='123', app_key_file=str(path), organizations=({'slug': 'example-org', 'installation_id': 1234},), dev_sqlite_url='sqlite:///' + str(tmp_path / 'cloud.db'))

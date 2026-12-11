import sqlite3

from fastapi import FastAPI
from pydantic import SecretStr

from src.app_controller import AppController
from src.authorisation.authorisation_controller import AuthorisationController
from src.attestation.attestation_service import google_attestation_roots
from src.authorisation.authorisation_service import AuthorisationService
from src.card.card_controller import CardController
from src.card.card_service import CardService
from src.key.key_controller import KeyController
from src.key.key_service import KeyService
from src.schema import require_schema
from src.config import load_config, LogLevel
from pydantic_settings import BaseSettings
from ipaddress import IPv4Address
from pathlib import Path


class Settings(BaseSettings):  # type: ignore[explicit-any]  # upstream: pydantic-settings PRs #557/#559 reverted Any fix
    """Application settings with all config values and override capability."""

    log_level: LogLevel
    port: int
    host: IPv4Address
    e2e: bool
    reload: bool
    db_path: Path
    require_attestation: bool
    # Secrets, read from the environment (see template-secrets.env)
    pay_imk: SecretStr
    pay_owner_token: SecretStr
    pay_register_token: SecretStr


def _fresh_schema(imk: bytes) -> sqlite3.Connection:
    """Empty in-memory database with the tables this build's services create."""
    fresh = sqlite3.connect(":memory:")
    AuthorisationService(CardService(fresh, None), KeyService(fresh, imk), imk)
    return fresh


class AppModule:
    """Module for creating basic FastAPI applications."""

    def __init__(self) -> None:
        """Initialize the app module with settings."""
        config = load_config()
        self.settings = Settings(
            log_level=config.log_level,
            port=config.port,
            host=config.host,
            e2e=config.e2e,
            reload=config.reload,
            db_path=config.db_path,
            require_attestation=config.require_attestation,
        )

    def import_module(self, app: FastAPI) -> None:
        """Register the routes."""
        app_controller = AppController()
        app.include_router(app_controller.router)
        # Reason: check_same_thread off because the app's loop thread isn't the one that built it;
        # the controllers are async, so the connection is still only used by one thread at a time
        # Reason: sqlite's "unable to open database file" doesn't say which; in the image it means no /data mount
        data_dir = Path(self.settings.db_path).parent
        if not data_dir.is_dir():
            raise FileNotFoundError(
                f"{data_dir} doesn't exist: mount a volume there for the database"
            )
        db = sqlite3.connect(self.settings.db_path, check_same_thread=False)
        imk = bytes.fromhex(self.settings.pay_imk.get_secret_value())
        trusted_roots = (
            google_attestation_roots() if self.settings.require_attestation else None
        )
        cards = CardService(db, trusted_roots)
        keys = KeyService(db, imk)
        authorisations = AuthorisationService(cards, keys, imk)
        require_schema(db, _fresh_schema(imk), str(self.settings.db_path))
        card_controller = CardController(cards, self.settings.pay_owner_token)
        app.include_router(card_controller.router)
        key_controller = KeyController(cards, keys)
        app.include_router(key_controller.router)
        authorisation_controller = AuthorisationController(
            authorisations, self.settings.pay_register_token
        )
        app.include_router(authorisation_controller.router)

    def create_app(self) -> FastAPI:
        """Create and configure the basic FastAPI application."""
        app = FastAPI()
        self.import_module(app)
        return app

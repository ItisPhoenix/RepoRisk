from pathlib import Path
from urllib.parse import urlsplit
from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT = Path(__file__).resolve().parent.parent

class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=ROOT / ".env", extra="ignore", populate_by_name=True)
    provider: str = Field("ollama", alias="REPORISK_AI_PROVIDER")
    data_dir: Path = Field(ROOT / ".data", alias="REPORISK_DATA_DIR")
    scanner_path: Path = Field(ROOT / ".tools/osv-scanner.exe", alias="REPORISK_SCANNER_PATH")
    ollama_base_url: str = "http://127.0.0.1:11434"
    ollama_model: str = "qwen3:4b-instruct-2507-q4_K_M"
    hosted_base_url: str = ""
    hosted_model: str = ""
    hosted_max_tokens: int = Field(4096, ge=512, le=8192)
    hosted_api_key: SecretStr = SecretStr("")
    github_token: SecretStr = SecretStr("")

    @field_validator("data_dir", "scanner_path")
    @classmethod
    def absolute(cls, v):
        return (ROOT / v).resolve() if not v.is_absolute() else v.resolve()

    @field_validator("provider")
    @classmethod
    def provider_name(cls, v):
        if v not in {"ollama", "hosted"}:
            raise ValueError("Provider must be ollama or hosted")
        return v

    @field_validator("ollama_base_url", "hosted_base_url")
    @classmethod
    def valid_endpoint(cls, v):
        if not v:
            return v
        p = urlsplit(v)
        if p.username or p.password or p.query or p.fragment or not p.hostname:
            raise ValueError("Use an API base URL without embedded credentials, query or fragment")
        if p.scheme != "https" and not (p.scheme == "http" and p.hostname in {"localhost", "127.0.0.1", "::1"}):
            raise ValueError("Remote provider connections require HTTPS")
        return v.rstrip("/")

    @property
    def hosted_endpoint(self):
        base = self.hosted_base_url.rstrip("/")
        return base if base.endswith("/chat/completions") else base + "/chat/completions"

    def configured(self, provider):
        if provider == "ollama":
            return bool(self.ollama_base_url and self.ollama_model)
        return provider == "hosted" and bool(self.hosted_base_url and self.hosted_model and self.hosted_api_key.get_secret_value())

    def redact(self, message, limit=2000):
        message = str(message)
        for secret in [self.hosted_api_key.get_secret_value(), self.github_token.get_secret_value()]:
            if secret:
                message = message.replace(secret, "[REDACTED]")
        return message[:limit] if limit is not None else message

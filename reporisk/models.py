import re
from urllib.parse import urlsplit
from pydantic import BaseModel, ConfigDict, Field, field_validator

class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    repository_url: str = Field(max_length=300)
    revision: str = Field("", max_length=200)
    subdirectory: str = Field("", max_length=300)
    provider: str = "ollama"

    @field_validator("repository_url")
    @classmethod
    def repository(cls, v):
        p = urlsplit(v.strip().rstrip("/"))
        if p.scheme != "https" or p.netloc.lower() != "github.com" or p.query or p.fragment:
            raise ValueError("Enter https://github.com/owner/repository")
        path = p.path.removesuffix(".git")
        if not re.fullmatch(r"/[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+", path) or any(x in {".", ".."} for x in path.split("/")):
            raise ValueError("Use the repository root URL, not a branch or file URL")
        return "https://github.com" + path

    @field_validator("subdirectory")
    @classmethod
    def subdir(cls, v):
        v = v.strip()
        if v and (v.startswith("/") or "\\" in v or ":" in v or any(x in {"", ".", ".."} for x in v.split("/")) or any(ord(x) < 32 for x in v)):
            raise ValueError("Subdirectory must be a relative repository path without traversal")
        return v

    @field_validator("revision")
    @classmethod
    def ref(cls, v):
        if any(ord(x) < 32 for x in v) or ".." in v or "\\" in v:
            raise ValueError("Invalid revision")
        return v.strip()

    @field_validator("provider")
    @classmethod
    def provider_name(cls, v):
        if v not in {"ollama", "hosted"}:
            raise ValueError("Select ollama or hosted")
        return v

    @property
    def slug(self):
        return urlsplit(self.repository_url).path.strip("/")

class Claim(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str = Field(min_length=1, max_length=1500)
    evidence_ids: list[str] = Field(min_length=1, max_length=8)

class Brief(BaseModel):
    model_config = ConfigDict(extra="forbid")
    explanation: Claim
    impact: list[Claim] = Field(max_length=5)
    prerequisites: list[Claim] = Field(max_length=5)
    review_questions: list[str] = Field(max_length=8)
    remediation: list[Claim] = Field(max_length=5)

    @field_validator("review_questions")
    @classmethod
    def bounded_questions(cls, values):
        if any(not v.strip() or len(v) > 500 for v in values):
            raise ValueError("Review questions must be nonempty and <=500 characters")
        return values

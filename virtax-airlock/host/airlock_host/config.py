"""The service's config: the JSON virtax hands it from `cluster.toml`. Unknown keys are refused."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Upstream(_Strict):
    base_url: str
    """Up to and including `/v1`."""
    key_variable: str | None = None
    """The environment variable that holds its key, put there by a virtax secret store."""
    timeout: float = 120.0


class Policy(_Strict):
    upstream: str = "default"
    models: list[str] = Field(default_factory=list)
    """Models a machine may ask for; empty for any."""
    block: list[str] = Field(default_factory=list)
    """Entity types that stop the request instead of being replaced."""
    closed_egress: bool = True
    """Refuse a machine that has another way out than the airlock."""
    guest_service: bool = True
    """Refuse a machine whose guest service does not attest."""
    forks: Literal["sealed", "any", "none"] = "sealed"
    """Which forks may call: those of a point taken clean, all, or none."""


class Config(_Strict):
    upstreams: dict[str, Upstream]
    policies: dict[str, Policy] = Field(default_factory=lambda: {"default": Policy()})
    api: str | None = None
    """The control API, asked whether a capture is over. Its key is AIRLOCK_API_KEY."""
    max_body: int = 4 * 1024 * 1024

    @model_validator(mode="after")
    def _known(self) -> Config:
        if "default" not in self.policies:
            raise ValueError("there must be a policy named default")
        for name, policy in self.policies.items():
            if policy.upstream not in self.upstreams:
                raise ValueError(f"policy {name} names the upstream {policy.upstream}, which is not there")
        return self

"""Application settings, loaded from environment variables."""

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_name: str = "MDefender Route API"
    env: str = "development"
    api_prefix: str = "/api/v1"
    public_app_url: str = "http://localhost:5173"

    # Auth
    secret_key: str = "dev-secret-change-me-in-production"
    access_token_minutes: int = 15
    refresh_token_days: int = 30
    verification_token_hours: int = 24
    reset_token_minutes: int = 30
    mfa_token_minutes: int = 5

    # Google OAuth
    google_client_id: str = ""

    # Resolver identity. These are documentation ranges; a real deployment
    # swaps them for the anycast pairs of each region.
    resolver_region: str = "dhaka"
    resolver_ipv4: str = "203.0.113.10"
    resolver_ipv4_secondary: str = "203.0.113.11"
    resolver_ipv6: str = "2001:db8:30::10"
    resolver_ipv6_secondary: str = "2001:db8:30::11"
    resolver_doh_host: str = "dns.mdefenderroute.com"
    resolver_dot_host: str = "dns.mdefenderroute.com"

    # Shared secret between the resolver and this API.
    resolver_secret: str = "dev-resolver-secret-change-me"
    engine_url: str = "http://127.0.0.1:8053"

    # Plan limits (networks per account)
    max_networks_free: int = 1
    max_networks_home: int = 1
    max_networks_school: int = 5
    max_networks_enterprise: int = 1000

    # Storage
    store_backend: str = "memory"  # "memory" | "mongo"
    mongo_uri: str = "mongodb://localhost:27017"
    mongo_db: str = "mdefender"

    # CORS & Trusted Proxies
    cors_origins: str = "http://localhost:5173,http://localhost:4173,http://localhost:7642"
    trusted_proxies: str = "127.0.0.1,::1,172.16.0.0/12,10.0.0.0/8,testclient"

    # Development helpers
    expose_dev_tokens: bool = False
    log_emails: bool = True

    @property
    def cors_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    @property
    def trusted_proxy_set(self) -> set[str]:
        return {ip.strip() for ip in self.trusted_proxies.split(",") if ip.strip()}

    @property
    def is_development(self) -> bool:
        return self.env in {"development", "local", "test"}


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()

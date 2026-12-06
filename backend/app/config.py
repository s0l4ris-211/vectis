from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    database_url: str
    jwt_secret: str
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 20
    admin_email: str = "admin@example.com"
    admin_password: str
    cors_origins: str = "http://localhost:5173,http://localhost:8080"

    defectdojo_url: str = ""
    defectdojo_api_key: str = ""
    defectdojo_verify_tls: bool = True
    defectdojo_engagement_id: int | None = None

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    @property
    def cors_origin_list(self):
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


settings = Settings()

"""config/settings.py — Centralized configuration"""
from pydantic_settings import BaseSettings
from functools import lru_cache
from typing import Optional


class Settings(BaseSettings):

    # ─── Mode ───────────────────────────────────────────────────
    deployment_mode: str = "htb"   # cloud | htb | local

    # ─── LLM Primary (OpenAI Enterprise or any LiteLLM provider) ─
    llm_provider:  str = "openai"
    llm_model:     str = "gpt-4o"
    llm_api_key:   str = ""
    llm_api_base:  str = "https://api.openai.com/v1"

    # ─── Per-task model overrides (optional) ────────────────────
    llm_model_synthesis:   str = ""   # default: llm_model
    llm_model_coordinator: str = ""   # default: llm_model
    llm_model_poc:         str = ""   # default: llm_model

    # ─── LLM Fallback (Claude — used if primary fails) ──────────
    claude_api_key:  str = ""
    fallback_model:  str = "anthropic/claude-sonnet-4-20250514"

    # ─── Legacy (kept for backward compat) ──────────────────────
    claude_model: str = "claude-sonnet-4-20250514"

    @property
    def litellm_model(self) -> str:
        """Full model string for LiteLLM: provider/model"""
        return f"{self.llm_provider}/{self.llm_model}"

    @property
    def synthesis_model(self) -> str:
        return f"{self.llm_provider}/{self.llm_model_synthesis}" \
               if self.llm_model_synthesis else self.litellm_model

    @property
    def coordinator_model(self) -> str:
        return f"{self.llm_provider}/{self.llm_model_coordinator}" \
               if self.llm_model_coordinator else self.litellm_model

    @property
    def poc_model(self) -> str:
        return f"{self.llm_provider}/{self.llm_model_poc}" \
               if self.llm_model_poc else self.litellm_model

    # ─── Proxmox ────────────────────────────────────────────────
    proxmox_host: str = "192.168.0.100"
    proxmox_user: str = "root@pam"
    proxmox_password: str = ""
    proxmox_node: str = "pve"
    proxmox_template_id: int = 9000
    proxmox_verify_ssl: bool = False

    # ─── Agent Network ──────────────────────────────────────────
    agent_network: str = "10.10.10.0/24"
    operator_ip: str = "10.10.10.10"

    # ─── HTB ────────────────────────────────────────────────────
    htb_vpn_interface: str = "tun0"
    htb_vpn_network: str = "10.10.14.0/24"
    htb_target_network: str = "10.129.0.0/16"

    # ─── Local Lab ──────────────────────────────────────────────
    local_target_network: str = "192.168.0.0/24"
    local_lan_interface: str = "eth0"

    # ─── Cloud ──────────────────────────────────────────────────
    do_api_key: str = ""
    vultr_api_key: str = ""
    linode_api_key: str = ""

    # ─── API ────────────────────────────────────────────────────
    api_host: str = "0.0.0.0"
    api_port: int = 8000
    secret_key: str = "change-me"
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 1440

    # ─── Database ───────────────────────────────────────────────
    postgres_user: str = "rfuser"
    postgres_password: str = "rfpass"
    postgres_db: str = "recon_framework"
    postgres_host: str = "postgres"
    postgres_port: int = 5432

    @property
    def database_url(self) -> str:
        return (f"postgresql+asyncpg://{self.postgres_user}:"
                f"{self.postgres_password}@{self.postgres_host}:"
                f"{self.postgres_port}/{self.postgres_db}")

    # ─── Redis ──────────────────────────────────────────────────
    redis_password: str = "rfredis"
    redis_host: str = "redis"
    redis_port: int = 6379

    @property
    def redis_url(self) -> str:
        return f"redis://:{self.redis_password}@{self.redis_host}:{self.redis_port}/0"

    # ─── Ligolo ─────────────────────────────────────────────────
    ligolo_proxy_port: int = 11601

    # ─── Scan Defaults ──────────────────────────────────────────
    default_scan_timeout: int = 7200
    max_concurrent_agents: int = 5
    rate_limit_requests: int = 50

    # ─── Logging ────────────────────────────────────────────────
    log_level: str = "INFO"

    # ─── Headless / CLI ─────────────────────────────────────────
    headless:          bool = False
    instruction_file:  str  = ""    # path to markdown instructions file
    output_file:       str  = ""    # path to write JSON results (headless)

    # ─── Agent → IP mapping ─────────────────────────────────────
    @property
    def agent_ips(self) -> dict:
        return {
            "crawler":        "10.10.10.101",
            "injection":      "10.10.10.102",
            "auth":           "10.10.10.103",
            "api_tester":     "10.10.10.104",
            "business_logic": "10.10.10.105",
        }

    @property
    def agent_vm_ids(self) -> dict:
        return {
            "crawler":        101,
            "injection":      102,
            "auth":           103,
            "api_tester":     104,
            "business_logic": 105,
        }

    class Config:
        env_file = ".env"
        case_sensitive = False


@lru_cache()
def get_settings() -> Settings:
    return Settings()

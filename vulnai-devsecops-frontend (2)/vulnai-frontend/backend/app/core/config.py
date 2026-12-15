from pydantic_settings import BaseSettings, SettingsConfigDict
from app.core.paths import APP_ROOT, SCAN_RESULTS_ROOT, WORDLIST_PATH

class Settings(BaseSettings):
    app_name: str = "VulnAI DevSecOps API"
    environment: str = "development"

    database_url: str = ""

    jwt_secret_key: str = "replace_this_with_a_long_random_secret_key"
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 1440

    frontend_origins: str = "http://localhost:5173"

    scan_timeout_seconds: int = 15
    scan_job_timeout_seconds: int = 1800
    max_redirects: int = 5
    scanner_wsl_distribution: str = "kali-linux"
    nikto_docker_image: str = "sullo/nikto:latest"
    scanner_docker_command: str = "docker"

    # Bounded concurrency and per-tool execution ceilings (seconds). Each is additionally
    # capped by scan_job_timeout_seconds. Override with env vars, e.g. SCANNER_TIMEOUT_NMAP=300.
    scanner_max_concurrency: int = 5
    scanner_timeout_nmap: int = 900
    scanner_timeout_nikto: int = 900
    scanner_timeout_wapiti: int = 1200
    scanner_timeout_sqlmap: int = 1200
    scanner_timeout_gobuster: int = 900
    scanner_timeout_wappalyzer: int = 120
    scanner_timeout_dig: int = 120
    scanner_timeout_garak: int = 600
    scanner_timeout_pyrit: int = 600
    scanner_timeout_promptfoo: int = 600
    scanner_timeout_giskard: int = 600
    scanner_timeout_art: int = 300

    # Optional explicit executable paths, resolved INSIDE the scanner runtime (WSL distro on
    # Windows, host PATH on Linux). Example: SCANNER_PATH_NMAP=/usr/local/bin/nmap
    scanner_path_nmap: str | None = None
    scanner_path_nikto: str | None = None
    scanner_path_wapiti: str | None = None
    scanner_path_sqlmap: str | None = None
    scanner_path_gobuster: str | None = None
    scanner_path_dig: str | None = None
    scanner_path_garak: str | None = None
    scanner_path_promptfoo: str | None = None

    # Phase 2 Assessment Scope & Allowlist Controls
    # Optional comma-separated global target allowlist (hostnames, wildcard *.domain, IPs, CIDRs).
    # When non-empty, targets must match BOTH the per-assessment authorized_scope AND this list.
    assessment_target_allowlist: str = ""
    assessment_max_concurrency: int = 3

    allow_private_targets: bool = False
    lab_mode: bool = False

    gemini_api_key: str | None = None
    openai_api_key: str | None = None

    kali_script_path: str = str(APP_ROOT / "scripts" / "kali_scanner.sh")
    scan_output_dir: str = str(SCAN_RESULTS_ROOT)
    kali_wordlist: str = str(WORDLIST_PATH)
    kali_enabled: bool = True
    wappalyzer_path: str | None = None

    model_config = SettingsConfigDict(
        env_file=(APP_ROOT / ".env", APP_ROOT.parent / ".env"),
        case_sensitive=False,
        extra="ignore"
    )

settings = Settings()

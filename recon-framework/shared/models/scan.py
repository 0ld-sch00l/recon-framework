"""shared/models/scan.py — Core data models"""
from enum import Enum
from datetime import datetime
from typing import Optional, List, Dict, Any
from pydantic import BaseModel
import uuid


class ScanStatus(str, Enum):
    PENDING      = "pending"
    PROVISIONING = "provisioning"
    RUNNING      = "running"
    SYNTHESIZING = "synthesizing"
    COMPLETE     = "complete"
    FAILED       = "failed"
    CANCELLED    = "cancelled"


class AgentStatus(str, Enum):
    IDLE     = "idle"
    RUNNING  = "running"
    COMPLETE = "complete"
    FAILED   = "failed"
    BLOCKED  = "blocked"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH     = "high"
    MEDIUM   = "medium"
    LOW      = "low"
    INFO     = "info"


class OWASPCategory(str, Enum):
    A01 = "A01:2021 Broken Access Control"
    A02 = "A02:2021 Cryptographic Failures"
    A03 = "A03:2021 Injection"
    A04 = "A04:2021 Insecure Design"
    A05 = "A05:2021 Security Misconfiguration"
    A06 = "A06:2021 Vulnerable and Outdated Components"
    A07 = "A07:2021 Identification and Auth Failures"
    A08 = "A08:2021 Software and Data Integrity Failures"
    A09 = "A09:2021 Security Logging Failures"
    A10 = "A10:2021 Server-Side Request Forgery"


class DeploymentMode(str, Enum):
    CLOUD = "cloud"
    HTB   = "htb"
    LOCAL = "local"


class AgentType(str, Enum):
    CRAWLER        = "crawler"
    INJECTION      = "injection"
    AUTH           = "auth"
    API_TESTER     = "api_tester"
    BUSINESS_LOGIC = "business_logic"
    SYNTHESIS      = "synthesis"


# ─── Tunnel Session ─────────────────────────────────────────────

class TunnelSession(BaseModel):
    agent_id:   str
    provider:   str
    region:     str
    vm_ip:      str
    vm_id:      str
    exit_ip:    str
    status:     str = "active"
    created_at: datetime = None

    def __init__(self, **data):
        super().__init__(**data)
        if not self.created_at:
            self.created_at = datetime.utcnow()


# ─── Scan Models ────────────────────────────────────────────────

class ScanScope(BaseModel):
    target_url:        str
    allowed_domains:   List[str] = []
    excluded_paths:    List[str] = []
    max_depth:         int = 5
    follow_redirects:  bool = True
    include_subdomains: bool = False


class ScanConfig(BaseModel):
    scope:           ScanScope
    agents:          List[AgentType] = [
        AgentType.CRAWLER, AgentType.INJECTION,
        AgentType.AUTH, AgentType.API_TESTER, AgentType.BUSINESS_LOGIC
    ]
    timeout_seconds: int = 7200
    rate_limit:      int = 50
    stealth_mode:    bool = True
    mode:            Optional[DeploymentMode] = None
    instructions:    str = ""   # from --instruction-file, injected into synthesis


class Scan(BaseModel):
    id:           str = None
    config:       ScanConfig
    status:       ScanStatus = ScanStatus.PENDING
    mode:         str = "htb"
    created_at:   datetime = None
    started_at:   Optional[datetime] = None
    completed_at: Optional[datetime] = None
    error:        Optional[str] = None

    def __init__(self, **data):
        super().__init__(**data)
        if not self.id:
            self.id = str(uuid.uuid4())
        if not self.created_at:
            self.created_at = datetime.utcnow()


# ─── Agent Task ─────────────────────────────────────────────────

class AgentTask(BaseModel):
    id:             str = None
    scan_id:        str
    agent_type:     AgentType
    target:         str
    config:         Dict[str, Any] = {}
    status:         AgentStatus = AgentStatus.IDLE
    tunnel:         Optional[TunnelSession] = None
    started_at:     Optional[datetime] = None
    completed_at:   Optional[datetime] = None
    findings_count: int = 0

    def __init__(self, **data):
        super().__init__(**data)
        if not self.id:
            self.id = str(uuid.uuid4())


# ─── Finding Models ─────────────────────────────────────────────

class Evidence(BaseModel):
    request:    str
    response:   str
    parameter:  Optional[str] = None
    payload:    Optional[str] = None
    screenshot: Optional[str] = None


class Finding(BaseModel):
    id:             str = None
    scan_id:        str
    agent_type:     AgentType
    title:          str
    description:    str
    severity:       Severity
    owasp_category: Optional[OWASPCategory] = None
    cvss_score:     Optional[float] = None
    url:            str
    parameter:      Optional[str] = None
    evidence:       Optional[Evidence] = None
    remediation:    Optional[str] = None
    references:     List[str] = []
    confirmed:      bool = False
    false_positive: bool = False
    discovered_at:  datetime = None

    def __init__(self, **data):
        super().__init__(**data)
        if not self.id:
            self.id = str(uuid.uuid4())
        if not self.discovered_at:
            self.discovered_at = datetime.utcnow()


class AttackChain(BaseModel):
    id:          str = None
    scan_id:     str
    title:       str
    description: str
    severity:    Severity
    findings:    List[str]
    steps:       List[str]
    impact:      str
    poc_code:    Optional[str] = None
    cvss_score:  Optional[float] = None

    def __init__(self, **data):
        super().__init__(**data)
        if not self.id:
            self.id = str(uuid.uuid4())


class ScanReport(BaseModel):
    scan_id:              str
    generated_at:         datetime = None
    target:               str
    mode:                 str
    duration_seconds:     int
    total_findings:       int
    findings_by_severity: Dict[str, int]
    findings:             List[Finding]
    attack_chains:        List[AttackChain]
    owasp_coverage:       Dict[str, int]
    executive_summary:    str
    risk_score:           float

    def __init__(self, **data):
        super().__init__(**data)
        if not self.generated_at:
            self.generated_at = datetime.utcnow()

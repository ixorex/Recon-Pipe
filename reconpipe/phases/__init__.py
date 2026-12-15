from reconpipe.phases.content import ContentPhase
from reconpipe.phases.dnsphase import DnsPhase
from reconpipe.phases.fingerprint import FingerprintPhase
from reconpipe.phases.jsextract import JsPhase
from reconpipe.phases.ports import PortScanPhase
from reconpipe.phases.probe import ProbePhase
from reconpipe.phases.subdomain import SubdomainPhase
from reconpipe.phases.vulns import VulnPhase

# Ordered pipeline. Report generation (phase 9) runs separately via reconpipe.report.
PHASES = [SubdomainPhase, DnsPhase, ProbePhase, FingerprintPhase, PortScanPhase,
          ContentPhase, JsPhase, VulnPhase]
PHASE_NAMES = [p.name for p in PHASES] + ["report"]

__all__ = ["PHASES", "PHASE_NAMES"]

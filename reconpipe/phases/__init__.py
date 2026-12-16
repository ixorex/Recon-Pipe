from reconpipe.phases.active import ActivePhase
from reconpipe.phases.content import ContentPhase
from reconpipe.phases.cvemap import CvePhase
from reconpipe.phases.deps import DepsPhase
from reconpipe.phases.dnsphase import DnsPhase
from reconpipe.phases.fingerprint import FingerprintPhase
from reconpipe.phases.jsextract import JsPhase
from reconpipe.phases.ports import PortScanPhase
from reconpipe.phases.probe import ProbePhase
from reconpipe.phases.subdomain import SubdomainPhase
from reconpipe.phases.vulns import VulnPhase

# Ordered pipeline. Report generation (last phase) runs separately via reconpipe.report.
# ActivePhase only sends payloads when enabled with --active; otherwise it records "skipped".
PHASES = [SubdomainPhase, DnsPhase, ProbePhase, FingerprintPhase, PortScanPhase,
          ContentPhase, JsPhase, DepsPhase, CvePhase, VulnPhase, ActivePhase]
PHASE_NAMES = [p.name for p in PHASES] + ["report"]

__all__ = ["PHASES", "PHASE_NAMES"]

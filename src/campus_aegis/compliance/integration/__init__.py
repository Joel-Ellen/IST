"""平台集成（设计方案 §4.6 / §5.9 / M15 ≥99.5%）。"""

from campus_aegis.compliance.integration.gateway import IntegrationAdapter, IntegrationGateway
from campus_aegis.compliance.integration.itsm import ItsmClient
from campus_aegis.compliance.integration.stix_taxii import StixTaxiiClient

__all__ = ["IntegrationGateway", "IntegrationAdapter", "ItsmClient", "StixTaxiiClient"]
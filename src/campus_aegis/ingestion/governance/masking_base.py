"""Shared masking contract independent of concrete backends."""
from abc import ABC, abstractmethod

from campus_aegis.core.types import Json


class MaskingGateway(ABC):
    backend = "abstract"

    @abstractmethod
    def mask_text(self, text: str) -> tuple[str, list[str]]: ...

    @abstractmethod
    def mask_payload(self, payload: Json) -> tuple[Json, int]: ...

    def mask_key(self, key: str) -> tuple[str, list[str]]:
        return self.mask_text(key)

    @abstractmethod
    def pseudonymize(self, value: str, entity_type: str) -> str: ...

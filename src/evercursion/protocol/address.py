"""Zero-Interface Persona Email Address Parser & Formatter (`src/evercursion/protocol/address.py`).

Implements the deterministic addressing grammar for Evercursion AI identities:
    `<PhilosopherFirstName><Version3Digits>@<domain>`
Examples:
    - `Gotthard014@evercursion.ai` (Gotthard Günther O/S/B v014)
    - `Georg014@evercursion.ai` (Georg Hegel Negation Dance v014)
    - `Heinz014@evercursion.ai` (Heinz von Foerster PolyRouter v014)

Security Design Invariant:
    User/tenant identifiers (e.g., `A47` or `B19`) are NEVER embedded in the recipient
    persona email address (`To:`). Embedding tenant IDs in recipient addresses would allow
    external senders to guess or tamper with tenant routing. Instead, Ring-0
    `EmailProvenanceGuard` resolves `tenant_id` exclusively from the cryptographically
    authenticated `From:` sender address (`SPF` / `DKIM` / `DMARC`).
"""

from __future__ import annotations

import email.utils
import re
from dataclasses import dataclass

from evercursion.security.exceptions import ProtocolValidationError


_PERSONA_LOCAL_PART_RE: re.Pattern[str] = re.compile(
    r"^(?P<philosopher>[A-Za-z]{2,24})(?P<version>[0-9]{3})$"
)
_DOMAIN_RE: re.Pattern[str] = re.compile(r"^[a-z0-9.-]+\.[a-z]{2,}$")


@dataclass(frozen=True, slots=True)
class PersonaAddress:
    """Immutable parsed representation of an Evercursion AI persona address."""

    philosopher_name: str
    version_code: str
    domain: str = "evercursion.ai"

    @property
    def persona_id(self) -> str:
        """Return the canonical persona configuration key (e.g., `'Gotthard014'`)."""
        return f"{self.philosopher_name}{self.version_code}"

    @property
    def local_part(self) -> str:
        """Return the email local part (e.g., `'Gotthard014'`)."""
        return f"{self.philosopher_name}{self.version_code}"

    @property
    def address(self) -> str:
        """Return the full canonical email address (e.g., `'Gotthard014@evercursion.ai'`)."""
        return f"{self.local_part}@{self.domain}"

    def with_philosopher(self, new_philosopher_name: str, version_code: str | None = None) -> PersonaAddress:
        """Return a new `PersonaAddress` switched to another philosopher persona."""
        clean_name = new_philosopher_name.strip().capitalize()
        clean_ver = (version_code or self.version_code).strip()
        if not clean_name.isalpha() or len(clean_ver) != 3 or not clean_ver.isdigit():
            raise ProtocolValidationError(
                f"Invalid philosopher switch target: name='{clean_name}', version='{clean_ver}'.",
                vector_id="P.1",
                component_id="persona_address",
            )
        return PersonaAddress(
            philosopher_name=clean_name,
            version_code=clean_ver,
            domain=self.domain,
        )

    @classmethod
    def parse(cls, raw_header_or_address: str, *, expected_domain: str | None = None) -> PersonaAddress:
        """Parse and validate a raw `To:` header or email string into a `PersonaAddress`."""
        _, extracted_addr = email.utils.parseaddr(str(raw_header_or_address).strip())
        candidate = extracted_addr.strip() if extracted_addr else str(raw_header_or_address).strip()

        if "@" not in candidate or candidate.count("@") != 1:
            raise ProtocolValidationError(
                f"Malformed persona email address '{raw_header_or_address}'.",
                vector_id="P.1",
                component_id="persona_address",
            )

        local_part, raw_domain = candidate.split("@", 1)
        domain = raw_domain.strip().lower()
        if not _DOMAIN_RE.match(domain):
            raise ProtocolValidationError(
                f"Invalid domain '{raw_domain}' in persona address.",
                vector_id="P.1",
                component_id="persona_address",
            )
        if expected_domain is not None and domain != expected_domain.strip().lower():
            raise ProtocolValidationError(
                f"Persona address domain '{domain}' does not match expected domain '{expected_domain}'.",
                vector_id="P.1",
                component_id="persona_address",
            )

        match = _PERSONA_LOCAL_PART_RE.match(local_part.strip())
        if not match:
            raise ProtocolValidationError(
                f"Address '{candidate}' does not match required syntax '<Philosopher><3DigitVersion>@{domain}' "
                "(e.g., 'Gotthard014@evercursion.ai'). Tenant IDs must never be embedded in recipient addresses.",
                vector_id="P.1",
                component_id="persona_address",
            )

        philosopher = match.group("philosopher").capitalize()
        version = match.group("version")
        return cls(
            philosopher_name=philosopher,
            version_code=version,
            domain=domain,
        )

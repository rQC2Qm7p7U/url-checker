from __future__ import annotations

import re
from dataclasses import dataclass, field

from backend.models import Finding
from backend.unpacker import normalize_scripts_isolated

_WALLET_PROVIDER_RE = re.compile(
    r"""\b(?:window\.ethereum|ethereum\.request|window\.solana|window\.phantom|window\.tronWeb|window\.ton)\b""",
    re.IGNORECASE,
)

# Поддерживает как true, так и !0 или 1 во втором аргументе setApprovalForAll(spender, !0)
_UNLIMITED_APPROVAL_RE = re.compile(
    r"""(?:setApprovalForAll\s*\([^)]*,\s*(?:true|!0|1)\s*\)|0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff|MaxUint256|increaseAllowance\s*\()""",
    re.IGNORECASE,
)

_PERMIT_BLIND_SIGN_RE = re.compile(
    r"""(?:['"]eth_sign['"]|signTypedData_v4[\s\S]{1,300}(?:PermitSingle|PermitBatch|Permit\b|OrderComponents|Seaport))""",
    re.IGNORECASE,
)

_AUTO_SEND_TX_RE = re.compile(
    r"""(?:['"]eth_sendTransaction['"]|solana\.signAndSendTransaction|tronWeb\.trx\.sendRawTransaction)""",
    re.IGNORECASE,
)


@dataclass
class Web3AnalysisResult:
    findings: list[Finding] = field(default_factory=list)
    touches_wallet_provider: bool = False


TRUSTED_WEB3_PROTOCOLS = {
    "uniswap.org",
    "app.uniswap.org",
    "metamask.io",
    "www.metamask.io",
    "opensea.io",
    "pancakeswap.finance",
    "aave.com",
    "lido.fi",
}


def analyze_web3(
    html_text: str,
    scripts_list: list[str],
    unpacked_fragments: list[str],
    is_trusted_domain: bool,
    final_host: str = "",
    normalized_scripts: list[str] | None = None,
) -> Web3AnalysisResult:
    res = Web3AnalysisResult()
    host_low = (final_host or "").lower().strip(".")
    # Полностью пропускаем Web3-проверку только на официальных Web3-протоколах,
    # но НЕ на обычных доверенных доменах (например, github.com / vk.com с UGC)
    if is_trusted_domain and host_low in TRUSTED_WEB3_PROTOCOLS:
        return res

    raw_combined = "\n".join([*scripts_list, *unpacked_fragments])
    if not raw_combined.strip():
        return res

    if normalized_scripts is not None:
        norm_frags, _ = normalize_scripts_isolated(unpacked_fragments) if unpacked_fragments else ([], [])
        norm_combined = "\n".join([*normalized_scripts, *norm_frags])
    else:
        norm_list, _ = normalize_scripts_isolated([*scripts_list, *unpacked_fragments])
        norm_combined = "\n".join(norm_list)
    combined = raw_combined + "\n" + norm_combined

    provider_match = _WALLET_PROVIDER_RE.search(combined)
    if provider_match:
        res.touches_wallet_provider = True

    # 1. Безлимитные подтверждения токенов / NFT (setApprovalForAll / MaxUint256)
    approval_match = _UNLIMITED_APPROVAL_RE.search(combined)
    if approval_match:
        res.touches_wallet_provider = True
        res.findings.append(
            Finding(
                id="WEB3_DRAINER_APPROVAL",
                category="web3_drainer",
                severity="critical",
                score_impact=65,
                title="Web3 Drainer: запрос полного доступа к токенам или NFT (setApprovalForAll / MaxUint256)",
                description=(
                    "Код страницы формирует транзакцию предоставления безлимитного права распоряжения "
                    "всеми токенами или NFT-коллекцией кошелька стороннему адресу."
                ),
                evidence=approval_match.group(0)[:200],
            )
        )

    # 2. Слепая подпись Permit / Permit2 / Seaport / eth_sign
    permit_match = _PERMIT_BLIND_SIGN_RE.search(combined)
    if permit_match:
        res.touches_wallet_provider = True
        res.findings.append(
            Finding(
                id="WEB3_PERMIT_BLIND_SIGN",
                category="web3_drainer",
                severity="critical",
                score_impact=55,
                title="Web3 Drainer: запрос слепой подписи (Permit2 / Seaport / eth_sign)",
                description=(
                    "Используется оффчейн-подпись Permit / Seaport или низкоуровневый eth_sign. "
                    "Злоумышленники используют эту подпись для вывода активов без оплаты газа самой жертвой."
                ),
                evidence=permit_match.group(0)[:200],
            )
        )

    # 3. Прямая отправка транзакции на неверифицированном домене
    tx_match = _AUTO_SEND_TX_RE.search(combined)
    if tx_match:
        res.touches_wallet_provider = True
        res.findings.append(
            Finding(
                id="WEB3_DIRECT_SEND_TX",
                category="web3_drainer",
                severity="high",
                score_impact=35,
                title="Инициализация перевода средств в Web3-кошельке (eth_sendTransaction)",
                description="Страница обращается к криптокошельку браузера для прямой отправки транзакции.",
                evidence=tx_match.group(0)[:180],
            )
        )

    return res

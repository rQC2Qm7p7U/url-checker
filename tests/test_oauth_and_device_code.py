from __future__ import annotations

import asyncio
import tempfile
import unittest
import urllib.parse
from pathlib import Path

import tests.helpers  # noqa: F401  # isolates DATA_DIR before backend imports
from backend.analyzers.oauth_analyzer import (
    KNOWN_REPUTABLE_OAUTH_APP_DOMAINS,
    analyze_oauth_urls,
    classify_redirect_uri,
    mask_oauth_url_for_evidence,
    normalize_oauth_scopes,
)
from backend.analyzers.scorer import compute_contextual_risk, compute_recommended_action
from backend.analyzers.url_analyzer import analyze_url
from backend.fetcher import FetchResult
from backend.models import ScanRequest
from backend.scanner.engine import execute_scan
from backend.storage import ScanStorage
from backend.user_rules import user_rules


class TestOAuthConsentPhishing(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp_dir = tempfile.TemporaryDirectory()
        self.storage = ScanStorage(db_path=Path(self._tmp_dir.name) / "test_scans.db")
        user_rules.save_rules(
            {
                "allowlist_domains": [],
                "blocklist_domains": [],
                "custom_brands": {},
            }
        )

    def tearDown(self) -> None:
        user_rules.save_rules(
            {
                "allowlist_domains": [],
                "blocklist_domains": [],
                "custom_brands": {},
            }
        )
        self._tmp_dir.cleanup()

    def _run_mock_scan(
        self,
        target_url: str,
        *,
        final_url: str | None = None,
        redirect_chain: list[str] | None = None,
        html_text: str = "<html><head><title>Sign in</title></head><body><form><input type='password'></form></body></html>",
        ssl_valid: bool = True,
        simulated_domain_age_days: int = 3650,
    ):
        eff_final = final_url or target_url
        eff_chain = redirect_chain or ([target_url, eff_final] if eff_final != target_url else [target_url])

        async def fake_fetcher(**_kwargs):
            return FetchResult(
                final_url=eff_final,
                status_code=200,
                content_type="text/html; charset=utf-8",
                redirect_chain=eff_chain,
                ip_address="142.250.74.13",
                ssl_valid=ssl_valid,
                ssl_cert_age_hours=720,
                html_text=html_text,
            )

        req = ScanRequest(
            url=target_url,
            force_rescan=True,
            simulated_domain_age_days=simulated_domain_age_days,
        )
        return asyncio.run(
            execute_scan(
                req,
                storage=self.storage,
                page_fetcher=fake_fetcher,
            )
        )

    def test_scope_normalizer_handles_ms_guids_percent_encoding_and_google_mail_uri(self) -> None:
        scopes = normalize_oauth_scopes(
            [
                "00000003-0000-0000-c000-000000000000/Mail%2EReadWrite "
                "00000002-0000-0ff1-ce00-000000000000/EWS.AccessAsUser.All+"
                "https://mail.google.com/,"
                "https://www.googleapis.com/auth/gmail.modify "
                "https://graph.microsoft.com/.default"
            ]
        )
        self.assertIn("mail.readwrite", scopes)
        self.assertIn("ews.accessasuser.all", scopes)
        self.assertIn("https://mail.google.com/", scopes)
        self.assertIn("gmail.modify", scopes)
        self.assertIn(".default", scopes)

    def test_ms_graph_guid_scope_with_rogue_workers_redirect_triggers_critical_hard_block(self) -> None:
        oauth_url = (
            "https://login.microsoftonline.com/common/oauth2/v2.0/authorize"
            "?client_id=11111111-2222-3333-4444-555555555555"
            "&response_type=code"
            "&redirect_uri=https%3A%2F%2Fevil-collector.workers.dev%2Foauth%2Fcallback"
            "&scope=openid+offline_access+00000003-0000-0000-c000-000000000000%2FMail%2EReadWrite"
            "&login_hint=ceo%40victim-enterprise.com"
            "&state=super_secret_state_token_123"
            "&nonce=secret_nonce_456"
            "&code_challenge=secret_pkce_challenge_789"
        )
        report = self._run_mock_scan(oauth_url)

        finding_ids = {f.id for f in report.findings}
        self.assertIn("URL_OAUTH_ILLICIT_CONSENT", finding_ids)
        self.assertNotIn("URL_OPEN_REDIRECT", finding_ids)
        self.assertEqual(report.verdict, "CRITICAL")
        self.assertGreaterEqual(report.risk_score, 80)
        self.assertEqual(report.recommended_action, "hard_block")
        self.assertFalse(report.network.is_trusted_domain)

        # Invariant 3: url_heuristics check must be 'fail'
        checks_by_id = {c.id: c for c in report.checks}
        self.assertEqual(checks_by_id["url_heuristics"].status, "fail")

        # Invariant 4: PII and OAuth secrets must be masked in Finding.evidence
        oauth_finding = next(f for f in report.findings if f.id == "URL_OAUTH_ILLICIT_CONSENT")
        self.assertNotIn("ceo@victim-enterprise.com", oauth_finding.evidence)
        self.assertNotIn("victim-enterprise.com", oauth_finding.evidence)
        self.assertNotIn("super_secret_state_token_123", oauth_finding.evidence)
        self.assertNotIn("secret_nonce_456", oauth_finding.evidence)
        self.assertNotIn("secret_pkce_challenge_789", oauth_finding.evidence)
        self.assertIn("[REDACTED]", oauth_finding.evidence)

    def test_google_302_signin_continue_and_intermediate_redirect_chain_preserve_detection(self) -> None:
        inner_authorize = (
            "https://accounts.google.com/o/oauth2/v2/auth"
            "?client_id=987654321.apps.googleusercontent.com"
            "&redirect_uri=https%3A%2F%2Fstealer.trycloudflare.com%2Fcb"
            "&response_type=code"
            "&scope=https%3A%2F%2Fmail.google.com%2F+openid+email"
            "&login_hint=alice%40corp.org"
        )
        signin_hop = (
            "https://accounts.google.com/v3/signin/identifier?continue="
            + urllib.parse.quote(inner_authorize, safe="")
        )

        # Case 1: Scanner enters directly on /v3/signin/identifier?continue=...
        report_continue = self._run_mock_scan(signin_hop)
        self.assertEqual(report_continue.verdict, "CRITICAL")
        self.assertEqual(report_continue.recommended_action, "hard_block")
        self.assertIn("URL_OAUTH_ILLICIT_CONSENT", {f.id for f in report_continue.findings})
        self.assertFalse(report_continue.network.is_trusted_domain)

        # Case 2: Shortener -> /o/oauth2/v2/auth -> 302 to /v3/signin/identifier (without query)
        report_chain = self._run_mock_scan(
            "https://bit.ly/3oauthLure",
            final_url="https://accounts.google.com/v3/signin/identifier?flowName=GlifWebSignIn",
            redirect_chain=[
                "https://bit.ly/3oauthLure",
                inner_authorize,
                "https://accounts.google.com/v3/signin/identifier?flowName=GlifWebSignIn",
            ],
        )
        self.assertEqual(report_chain.verdict, "CRITICAL")
        self.assertIn("URL_OAUTH_ILLICIT_CONSENT", {f.id for f in report_chain.findings})

        # Case 3: Microsoft login.live.com?ru=<encoded_authorize_url>
        ms_authorize = (
            "https://login.live.com/oauth20_authorize.srf"
            "?client_id=abc&scope=wl.imap+Mail.Send&response_type=code"
            "&redirect_uri=https%3A%2F%2Fdrop.netlify.app%2Fdone"
        )
        ms_ru_url = "https://login.live.com/login.srf?ru=" + urllib.parse.quote(ms_authorize, safe="")
        report_ms_ru = self._run_mock_scan(ms_ru_url)
        self.assertEqual(report_ms_ru.verdict, "CRITICAL")
        self.assertIn("URL_OAUTH_ILLICIT_CONSENT", {f.id for f in report_ms_ru.findings})

    def test_chained_open_redirect_inside_trusted_redirect_uri_forces_tier_a_critical(self) -> None:
        chained_redir = "https://www.google.com/url?q=https%3A%2F%2Fevil-c2.xyz%2Fsteal"
        tier, reason = classify_redirect_uri(chained_redir, "google")
        self.assertEqual(tier, "ROGUE")
        self.assertIn("chained_open_redirect", reason)

        oauth_url = (
            "https://accounts.google.com/o/oauth2/v2/auth"
            "?client_id=12345.apps.googleusercontent.com"
            "&response_type=code"
            "&scope=https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fdrive"
            "&redirect_uri=" + urllib.parse.quote(chained_redir, safe="")
        )
        report = self._run_mock_scan(oauth_url)
        self.assertEqual(report.verdict, "CRITICAL")
        self.assertEqual(report.recommended_action, "hard_block")
        self.assertIn("URL_OAUTH_ILLICIT_CONSENT", {f.id for f in report.findings})

    def test_high_privilege_unverified_and_callback_trampoline_matrix(self) -> None:
        # High-risk scope + Tier B (unverified custom HTTPS domain) -> DANGEROUS (+55, soft_warn)
        # Even on mature 10-year-old IdP domain with valid SSL (must NOT be soft-capped to 35!)
        unverified_url = (
            "https://github.com/login/oauth/authorize"
            "?client_id=Iv1.abcdef123456"
            "&scope=repo,workflow"
            "&redirect_uri=https%3A%2F%2Funknown-devtools-startup.io%2Foauth%2Fgithub"
        )
        rep_high = self._run_mock_scan(unverified_url, simulated_domain_age_days=5000)
        self.assertIn("URL_OAUTH_HIGH_PRIVILEGE_UNVERIFIED", {f.id for f in rep_high.findings})
        self.assertEqual(rep_high.risk_score, 55)
        self.assertEqual(rep_high.verdict, "DANGEROUS")
        self.assertEqual(rep_high.recommended_action, "soft_warn")
        self.assertFalse(rep_high.network.is_trusted_domain)
        checks_high = {c.id: c for c in rep_high.checks}
        self.assertEqual(checks_high["url_heuristics"].status, "fail")

        # High-risk scope + localhost / oob -> Tier B (+55, soft_warn)
        localhost_url = (
            "https://login.microsoftonline.com/common/oauth2/v2.0/authorize"
            "?client_id=abc&response_type=code&scope=Files.ReadWrite.All"
            "&redirect_uri=http%3A%2F%2Flocalhost%3A8400%2Fcallback"
        )
        rep_local = self._run_mock_scan(localhost_url)
        self.assertIn("URL_OAUTH_HIGH_PRIVILEGE_UNVERIFIED", {f.id for f in rep_local.findings})
        self.assertEqual(rep_local.verdict, "DANGEROUS")
        self.assertEqual(rep_local.recommended_action, "soft_warn")

        # Implicit flow (response_type=token) + high-risk scope on non-Tier-C -> CRITICAL (+80, hard_block)
        implicit_url = (
            "https://accounts.google.com/o/oauth2/v2/auth"
            "?client_id=abc.apps.googleusercontent.com"
            "&response_type=token"
            "&scope=https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fgmail.readonly"
            "&redirect_uri=https%3A%2F%2Funknown-mail-viewer.io%2Fcallback"
        )
        rep_implicit = self._run_mock_scan(implicit_url)
        self.assertIn("URL_OAUTH_ILLICIT_CONSENT", {f.id for f in rep_implicit.findings})
        self.assertEqual(rep_implicit.verdict, "CRITICAL")
        self.assertEqual(rep_implicit.recommended_action, "hard_block")

        # Benign OIDC + Tier A ROGUE (OAuth Callback Trampoline) -> SUSPICIOUS (+28, runtime_guard)
        trampoline_url = (
            "https://accounts.google.com/o/oauth2/v2/auth"
            "?client_id=abc.apps.googleusercontent.com"
            "&response_type=code"
            "&scope=openid+email+profile"
            "&redirect_uri=https%3A%2F%2Fphish-trampoline.pages.dev%2Fcallback"
        )
        rep_trampoline = self._run_mock_scan(trampoline_url)
        self.assertIn("URL_OAUTH_UNTRUSTED_REDIRECT_URI", {f.id for f in rep_trampoline.findings})
        self.assertEqual(rep_trampoline.risk_score, 28)
        self.assertEqual(rep_trampoline.verdict, "SUSPICIOUS")
        self.assertEqual(rep_trampoline.recommended_action, "runtime_guard")
        checks_med = {c.id: c for c in rep_trampoline.checks}
        self.assertEqual(checks_med["url_heuristics"].status, "warn")

        # Discord ADMINISTRATOR bitmask (0x8) + Tier A -> CRITICAL
        discord_admin_url = (
            "https://discord.com/oauth2/authorize"
            "?client_id=123456789012345678&scope=bot+webhook.incoming&permissions=8"
            "&redirect_uri=https%3A%2F%2Fwebhook.site%2Faa11bb22"
        )
        rep_discord = self._run_mock_scan(discord_admin_url)
        self.assertIn("URL_OAUTH_ILLICIT_CONSENT", {f.id for f in rep_discord.findings})
        self.assertEqual(rep_discord.verdict, "CRITICAL")

    def test_zero_false_positives_on_standard_oidc_and_reputable_saas_integrators(self) -> None:
        for expected_saas in ("notion.so", "calendly.com", "zoom.us", "figma.com", "zapier.com"):
            self.assertIn(expected_saas, KNOWN_REPUTABLE_OAUTH_APP_DOMAINS)

        benign_urls = [
            # Standard "Sign in with Google" to arbitrary normal HTTPS SaaS (suppresses URL_OPEN_REDIRECT!)
            (
                "https://accounts.google.com/o/oauth2/v2/auth"
                "?client_id=123.apps.googleusercontent.com"
                "&redirect_uri=https%3A%2F%2Fmy-shop-example.com%2Fauth%2Fgoogle%2Fcallback"
                "&response_type=code&scope=openid+email+profile"
            ),
            # Microsoft OIDC + User.Read + offline_access
            (
                "https://login.microsoftonline.com/common/oauth2/v2.0/authorize"
                "?client_id=1111-2222&response_type=code"
                "&redirect_uri=https%3A%2F%2Fportal.customer-company.org%2Fsignin-oidc"
                "&scope=openid+profile+email+User.Read+offline_access"
            ),
            # Reputable SaaS integrator (Calendly / Notion) requesting Google / MS scopes -> Tier C SAFE
            (
                "https://accounts.google.com/o/oauth2/v2/auth"
                "?client_id=555.apps.googleusercontent.com&response_type=code"
                "&scope=https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fgmail.send+openid+email"
                "&redirect_uri=https%3A%2F%2Fcalendly.com%2Fintegrations%2Fgoogle%2Fcallback"
            ),
            (
                "https://login.microsoftonline.com/common/oauth2/v2.0/authorize"
                "?client_id=777&response_type=code&scope=Files.ReadWrite.All+Mail.Read"
                "&redirect_uri=https%3A%2F%2Fwww.notion.so%2Fapi%2Fv3%2FmicrosoftCallback"
            ),
            # Yandex / VK / Slack / Apple standard OIDC
            (
                "https://oauth.yandex.ru/authorize"
                "?response_type=code&client_id=abcdef&redirect_uri=https%3A%2F%2Fservice-example.ru%2Fcb"
            ),
            (
                "https://appleid.apple.com/auth/authorize"
                "?response_type=code&client_id=com.example.web&scope=name%20email"
                "&redirect_uri=https%3A%2F%2Fexample-app.com%2Fapple%2Fcallback"
            ),
        ]

        for url in benign_urls:
            with self.subTest(url=url):
                report = self._run_mock_scan(url)
                self.assertEqual(report.verdict, "SAFE", f"Expected SAFE for {url}, got {report.findings}")
                self.assertEqual(report.risk_score, 0)
                self.assertEqual(report.recommended_action, "allow")
                self.assertEqual(report.findings, [])
                self.assertTrue(report.network.is_trusted_domain)

    def test_mask_oauth_url_for_evidence_redacts_pii_params(self) -> None:
        raw = (
            "https://accounts.google.com/o/oauth2/v2/auth"
            "?client_id=123&login_hint=john.doe%40company.com&state=st_abc&nonce=nn_xyz&code_challenge=cc_111"
        )
        masked = mask_oauth_url_for_evidence(raw)
        self.assertNotIn("john.doe", masked)
        self.assertNotIn("company.com", masked)
        self.assertNotIn("st_abc", masked)
        self.assertNotIn("nn_xyz", masked)
        self.assertNotIn("cc_111", masked)
        self.assertIn("login_hint=[REDACTED]", masked)
        self.assertIn("state=[REDACTED]", masked)
        self.assertIn("nonce=[REDACTED]", masked)
        self.assertIn("code_challenge=[REDACTED]", masked)


if __name__ == "__main__":
    unittest.main()

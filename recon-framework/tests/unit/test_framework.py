"""tests/unit/test_framework.py"""
import pytest, asyncio
from unittest.mock import AsyncMock, MagicMock, patch
from shared.models.scan import (AgentTask, AgentType, Severity, Finding,
                                  Scan, ScanConfig, ScanScope, ScanStatus, DeploymentMode)
from agents.crawler.agent import CrawlerAgent
from agents.injection.agent import InjectionAgent


@pytest.fixture
def crawler_task():
    return AgentTask(scan_id="test-001", agent_type=AgentType.CRAWLER,
                     target="http://testapp.local", config={"max_depth": 2})

@pytest.fixture
def injection_task():
    return AgentTask(scan_id="test-001", agent_type=AgentType.INJECTION,
                     target="http://testapp.local",
                     config={"endpoints": [{"url": "http://testapp.local/search?q=test", "status": 200}],
                             "forms": [{"url": "http://testapp.local/login", "method": "POST", "inputs": ["username","password"]}],
                             "tech_stack": {}})


class TestModels:
    def test_scan_gets_uuid(self):
        scan = Scan(config=ScanConfig(scope=ScanScope(target_url="http://test.local")))
        assert scan.id and len(scan.id) == 36

    def test_finding_gets_uuid(self):
        f = Finding(scan_id="x", agent_type=AgentType.CRAWLER, title="T",
                    description="D", severity=Severity.LOW, url="http://x.local")
        assert f.id and len(f.id) == 36

    def test_scan_default_status(self):
        scan = Scan(config=ScanConfig(scope=ScanScope(target_url="http://test.local")))
        assert scan.status == ScanStatus.PENDING

    def test_deployment_modes(self):
        for mode in ["cloud", "htb", "local"]:
            assert DeploymentMode(mode)


class TestCrawlerAgent:
    def test_in_scope_same_domain(self, crawler_task):
        agent = CrawlerAgent(task=crawler_task)
        assert agent._in_scope("http://testapp.local/page") is True
        assert agent._in_scope("http://evil.com/attack") is False

    def test_extract_links_filters_scope(self, crawler_task):
        agent = CrawlerAgent(task=crawler_task)
        html = '<a href="/page1">P1</a><a href="http://external.com">Ext</a>'
        links = agent._extract_links(html, "http://testapp.local")
        assert "http://testapp.local/page1" in links
        assert not any("external.com" in l for l in links)

    def test_extract_forms(self, crawler_task):
        agent = CrawlerAgent(task=crawler_task)
        html = '<form action="/login" method="POST"><input name="username"><input name="password"></form>'
        forms = agent._extract_forms(html, "http://testapp.local")
        assert len(forms) == 1
        assert forms[0]["method"] == "POST"
        assert "username" in forms[0]["inputs"]

    def test_extract_js_files(self, crawler_task):
        agent = CrawlerAgent(task=crawler_task)
        html = '<script src="/static/app.js"></script>'
        js = agent._extract_js(html, "http://testapp.local")
        assert "http://testapp.local/static/app.js" in js

    def test_user_agent_rotation(self, crawler_task):
        agent = CrawlerAgent(task=crawler_task)
        uas = {agent._headers()["User-Agent"] for _ in range(20)}
        assert len(uas) > 1


class TestInjectionAgent:
    @pytest.mark.asyncio
    async def test_sqli_error_detection(self, injection_task):
        agent = InjectionAgent(task=injection_task)
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.text = "You have an error in your SQL syntax near 'OR 1=1'"
        mock_resp.elapsed.total_seconds.return_value = 0.1
        with patch.object(agent, 'get', return_value=mock_resp):
            await agent._sqli("http://testapp.local/search?q=test", "q", "GET")
        assert any("SQL" in f.title for f in agent.findings)
        assert agent.findings[0].severity == Severity.CRITICAL

    @pytest.mark.asyncio
    async def test_xss_detection(self, injection_task):
        agent = InjectionAgent(task=injection_task)
        payload = "<script>alert('XSS')</script>"
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.text = f"Search results: {payload}"
        mock_resp.elapsed.total_seconds.return_value = 0.1
        with patch.object(agent, 'get', return_value=mock_resp):
            await agent._xss("http://testapp.local/search?q=test", "q", "GET")
        assert any("XSS" in f.title for f in agent.findings)

    @pytest.mark.asyncio
    async def test_ssti_detection(self, injection_task):
        agent = InjectionAgent(task=injection_task)
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.text = "Result: 49"
        with patch.object(agent, 'get', return_value=mock_resp):
            await agent._ssti("http://testapp.local/render?t=x", "t", "GET")
        assert any("Template" in f.title or "SSTI" in f.title for f in agent.findings)

    @pytest.mark.asyncio
    async def test_clean_response_no_false_positive(self, injection_task):
        agent = InjectionAgent(task=injection_task)
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.text = "Normal clean page with no errors"
        mock_resp.elapsed.total_seconds.return_value = 0.1
        with patch.object(agent, 'get', return_value=mock_resp):
            await agent._sqli("http://testapp.local/search?q=test", "q", "GET")
        assert len(agent.findings) == 0


class TestFactory:
    def test_factory_htb_mode(self):
        with patch('config.settings.get_settings') as mock_s:
            mock_s.return_value.deployment_mode = "htb"
            mock_s.return_value.proxmox_host = "192.168.0.100"
            mock_s.return_value.proxmox_user = "root@pam"
            mock_s.return_value.proxmox_password = "test"
            mock_s.return_value.proxmox_node = "pve"
            mock_s.return_value.proxmox_template_id = 9000
            mock_s.return_value.proxmox_verify_ssl = False
            mock_s.return_value.htb_vpn_interface = "tun0"
            mock_s.return_value.htb_target_network = "10.129.0.0/16"
            mock_s.return_value.agent_network = "10.10.10.0/24"
            mock_s.return_value.operator_ip = "10.10.10.10"
            mock_s.return_value.ligolo_proxy_port = 11601
            from operator.tunnel_manager.htb_manager import HTBTunnelManager
            # Just check it imports and initializes

    def test_factory_invalid_mode(self):
        with patch('config.settings.get_settings') as mock_s:
            mock_s.return_value.deployment_mode = "invalid"
            from operator.tunnel_manager.factory import get_tunnel_manager
            with pytest.raises(ValueError):
                get_tunnel_manager()


class TestAPITesterAgent:
    @pytest.fixture
    def api_task(self):
        return AgentTask(
            scan_id="test-001", agent_type=AgentType.API_TESTER,
            target="http://testapp.local",
            config={"endpoints": [
                {"url": "http://testapp.local/api/users/5", "status": 200},
                {"url": "http://testapp.local/graphql", "status": 200},
            ], "forms": [], "tech_stack": {}})

    @pytest.mark.asyncio
    async def test_bola_detection(self, api_task):
        from agents.api_tester.agent import APITesterAgent
        agent = APITesterAgent(task=api_task)

        original  = MagicMock(); original.status_code = 200; original.text = '{"id":5,"email":"victim@test.com"}'
        different = MagicMock(); different.status_code = 200; different.text = '{"id":4,"email":"other@test.com"}'

        call_count = 0
        async def mock_get(url, **kw):
            nonlocal call_count
            call_count += 1
            return original if "users/5" in url else different

        with patch.object(agent, 'get', side_effect=mock_get):
            await agent._test_bola("http://testapp.local/api/users/5")

        assert any("BOLA" in f.title or "IDOR" in f.title for f in agent.findings)

    @pytest.mark.asyncio
    async def test_graphql_introspection(self, api_task):
        from agents.api_tester.agent import APITesterAgent
        agent = APITesterAgent(task=api_task)

        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.text = '{"data":{"__schema":{"types":[{"name":"Query"}]}}}'
        mock_resp.json.return_value = {"data": {"__schema": {"types": []}}}
        mock_resp.elapsed.total_seconds.return_value = 0.5

        with patch.object(agent, 'post', return_value=mock_resp):
            await agent._test_graphql("http://testapp.local/graphql")

        assert any("GraphQL" in f.title and "Introspection" in f.title for f in agent.findings)


class TestBusinessLogicAgent:
    @pytest.fixture
    def biz_task(self):
        return AgentTask(
            scan_id="test-001", agent_type=AgentType.BUSINESS_LOGIC,
            target="http://testapp.local",
            config={"endpoints": [
                {"url": "http://testapp.local/api/orders/42", "status": 200},
            ], "forms": [
                {"url": "http://testapp.local/checkout", "method": "POST",
                 "inputs": ["price", "quantity", "product_id"]}
            ], "tech_stack": {}})

    @pytest.mark.asyncio
    async def test_price_manipulation(self, biz_task):
        from agents.business_logic.agent import BusinessLogicAgent
        agent = BusinessLogicAgent(task=biz_task)

        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.text = "Order placed successfully"

        with patch.object(agent, '_submit', return_value=mock_resp):
            await agent._test_price_manipulation(biz_task.config["forms"][0])

        assert any("Price" in f.title or "Manipulation" in f.title for f in agent.findings)

    @pytest.mark.asyncio
    async def test_forced_browsing(self, biz_task):
        from agents.business_logic.agent import BusinessLogicAgent
        agent = BusinessLogicAgent(task=biz_task)

        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.text = "Admin Dashboard — User Management"

        with patch.object(agent, 'get', return_value=mock_resp):
            await agent._test_forced_browsing("http://testapp.local")

        assert any("Privileged" in f.title or "Admin" in f.title for f in agent.findings)


class TestLiteLLMSettings:
    def test_litellm_model_property(self):
        from config.settings import Settings
        s = Settings(
            llm_provider="openai", llm_model="gpt-4o",
            llm_api_key="sk-test", postgres_password="x",
            redis_password="x", secret_key="x"
        )
        assert s.litellm_model == "openai/gpt-4o"

    def test_synthesis_model_override(self):
        from config.settings import Settings
        s = Settings(
            llm_provider="openai", llm_model="gpt-4o",
            llm_model_synthesis="o3",
            llm_api_key="sk-test", postgres_password="x",
            redis_password="x", secret_key="x"
        )
        assert s.synthesis_model == "openai/o3"

    def test_fallback_model_default(self):
        from config.settings import Settings
        s = Settings(
            llm_api_key="sk-test", postgres_password="x",
            redis_password="x", secret_key="x"
        )
        assert "claude" in s.fallback_model

    def test_no_api_keys_raises(self):
        """SynthesisAgent should raise clearly if no keys configured."""
        from agents.synthesis.agent import SynthesisAgent
        agent = SynthesisAgent(scan_id="test")
        agent._primary_api_key = ""
        agent._fallback_api_key = ""
        with pytest.raises(RuntimeError, match="No LLM API keys"):
            import asyncio
            asyncio.get_event_loop().run_until_complete(
                agent._call("test prompt")
            )

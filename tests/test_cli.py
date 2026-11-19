import base64
import json
import os
import subprocess
import sys

import pytest
from ruamel.yaml import YAML

from baton_auth import broker, importer
from baton_auth.cli import build_parser, main
from baton_auth.vault import Vault


def _key() -> str:
    return base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")


@pytest.fixture()
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("BATON_MASTER_KEY", _key())
    monkeypatch.delenv("BATON_STATE_DIR", raising=False)
    return tmp_path / "state"


def test_parser_has_no_conflicting_options():
    # Only list commands expose the JSON option they implement.
    parser = build_parser()
    for argv in (
        ["status"],
        ["cred", "list"],
        ["ctx", "list"],
        ["lease", "list"],
        ["http", "ctx", "https://example.com", "--body", "{}"],
        ["cred", "list", "--json"],
        ["ctx", "list", "--json"],
        ["lease", "list", "--json"],
        ["setup"],
        ["setup", "--root", "servers"],
    ):
        assert parser.parse_args(argv) is not None


def test_status_and_lists(env, capsys):
    assert main(["status", "--state-dir", str(env)]) == 0
    assert main(["cred", "list", "--state-dir", str(env)]) == 0
    assert main(["ctx", "list", "--state-dir", str(env)]) == 0
    out = capsys.readouterr().out
    assert "blake3" in out


def test_setup_prints_and_merges_mcp_config_without_opening_vault(env, tmp_path, capsys):
    assert main(["setup", "--state-dir", str(env)]) == 0
    config = json.loads(capsys.readouterr().out)
    entry = config["mcpServers"]["baton"]
    assert entry["command"] == sys.executable
    assert entry["args"] == ["-m", "baton_auth.mcp_server"]
    assert entry["env"]["BATON_STATE_DIR"] == str(env)
    assert not env.exists()

    target = tmp_path / "client" / "mcp.json"
    target.parent.mkdir()
    target.write_text(json.dumps({"mcpServers": {"other": {"command": "other"}}}))
    assert main(["setup", "--output", str(target), "--state-dir", str(env)]) == 0
    assert main(["setup", "--output", str(target), "--state-dir", str(env)]) == 0
    saved = json.loads(target.read_text())
    assert saved["mcpServers"]["other"] == {"command": "other"}
    assert saved["mcpServers"]["baton"] == entry
    assert os.stat(target).st_mode & 0o777 == 0o600

    vscode = tmp_path / "vscode.json"
    assert main(["setup", "--client", "vscode", "--output", str(vscode), "--state-dir", str(env)]) == 0
    assert json.loads(vscode.read_text())["servers"]["baton"] == {"type": "stdio", **entry}


def test_setup_client_commands_use_installed_python(env, monkeypatch):
    calls = []
    monkeypatch.setattr("baton_auth.cli.subprocess.run", lambda cmd, check: calls.append(cmd))
    assert main(["setup", "--client", "codex", "--state-dir", str(env)]) == 0
    assert main(["setup", "--client", "claude-code", "--state-dir", str(env)]) == 0
    assert calls[0] == [
        "codex", "mcp", "add", "baton", "--env", f"BATON_STATE_DIR={env}",
        "--", sys.executable, "-m", "baton_auth.mcp_server",
    ]
    assert calls[1] == [
        "claude", "mcp", "add", "--env", f"BATON_STATE_DIR={env}",
        "--transport", "stdio", "--scope", "user", "baton", "--",
        sys.executable, "-m", "baton_auth.mcp_server",
    ]


def test_muse_code_setup_preserves_settings_and_legacy_key(env, tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    target = tmp_path / "xdg" / "muse" / "settings.json"
    assert main(["setup", "--client", "muse-code", "--state-dir", str(env)]) == 0
    data = json.loads(target.read_text())
    assert data["schema_version"] == 1
    assert data["mcpServers"]["baton"]["type"] == "stdio"
    assert data["mcpServers"]["baton"]["env"]["BATON_STATE_DIR"] == str(env)

    target.write_text(json.dumps({
        "schema_version": 1,
        "model": "keep-me",
        "mcp_servers": {
            "other": {"transport": "stdio", "command": "other"},
            "baton": {"env": {"EXTRA": "keep"}},
        },
    }))
    assert main(["setup", "--client", "muse-code", "--state-dir", str(env)]) == 0
    data = json.loads(target.read_text())
    assert data["model"] == "keep-me"
    assert "mcpServers" not in data
    assert data["mcp_servers"]["other"]["command"] == "other"
    assert data["mcp_servers"]["baton"]["transport"] == "stdio"
    assert data["mcp_servers"]["baton"]["env"]["EXTRA"] == "keep"


def test_hermes_agent_setup_preserves_yaml_and_other_servers(env, tmp_path, monkeypatch):
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "hermes"))
    target = tmp_path / "hermes" / "config.yaml"
    target.parent.mkdir()
    target.write_text(
        "# keep this comment\nmodel: existing\nmcp_servers:\n"
        "  other:\n    command: other\n"
        "  baton:\n    env:\n      EXTRA: keep\n"
    )
    assert main(["setup", "--client", "hermes-agent", "--state-dir", str(env)]) == 0
    saved = target.read_text()
    assert "# keep this comment" in saved
    data = YAML().load(saved)
    assert data["model"] == "existing"
    assert data["mcp_servers"]["other"]["command"] == "other"
    baton = data["mcp_servers"]["baton"]
    assert baton["command"] == sys.executable
    assert baton["args"] == ["-m", "baton_auth.mcp_server"]
    assert baton["env"] == {"EXTRA": "keep", "BATON_STATE_DIR": str(env)}
    assert os.stat(target).st_mode & 0o777 == 0o600


def test_muse_code_refuses_ambiguous_mcp_keys(env, tmp_path, capsys):
    target = tmp_path / "settings.json"
    original = '{"schema_version":1,"mcpServers":{},"mcp_servers":{}}'
    target.write_text(original)
    assert main([
        "setup", "--client", "muse-code", "--output", str(target),
        "--state-dir", str(env),
    ]) == 1
    assert target.read_text() == original
    assert "both Muse MCP keys" in capsys.readouterr().err


@pytest.mark.parametrize("client", ["generic", "hermes-agent", "agents-md"])
def test_setup_reports_invalid_file_encoding(tmp_path, capsys, client):
    target = tmp_path / "config"
    original = b"invalid UTF-8: \xff"
    target.write_bytes(original)

    assert main(["setup", "--client", client, "--output", str(target)]) == 1
    error = capsys.readouterr().err
    assert str(target) in error
    assert "expected UTF-8 text" in error
    assert target.read_bytes() == original


def test_hermes_setup_reports_yaml_location_without_echoing_values(tmp_path, capsys):
    target = tmp_path / "config.yaml"
    original = "mcp_servers: {}\nenv: {TOKEN: example-token] }\n"
    target.write_text(original, encoding="utf-8")

    assert main(["setup", "--client", "hermes-agent", "--output", str(target)]) == 1
    error = capsys.readouterr().err
    assert str(target) in error
    assert "invalid YAML at line 2, column " in error
    assert "example-token" not in error
    assert target.read_text(encoding="utf-8") == original


def test_setup_zed_windsurf_claude_desktop_and_agents_md(env, tmp_path):
    zed_file = tmp_path / "zed.json"
    zed_file.write_text('{"theme": "One Dark"}')
    assert main([
        "setup", "--client", "zed", "--output", str(zed_file), "--state-dir", str(env),
    ]) == 0
    zed_data = json.loads(zed_file.read_text())
    assert zed_data["theme"] == "One Dark"
    assert zed_data["context_servers"]["baton"]["env"]["BATON_STATE_DIR"] == str(env)

    ws_file = tmp_path / "windsurf.json"
    assert main([
        "setup", "--client", "windsurf", "--output", str(ws_file), "--state-dir", str(env),
    ]) == 0
    assert json.loads(ws_file.read_text())["mcpServers"]["baton"]["command"] == sys.executable

    cd_file = tmp_path / "claude_desktop.json"
    assert main([
        "setup", "--client", "claude-desktop", "--output", str(cd_file), "--state-dir", str(env),
    ]) == 0
    assert json.loads(cd_file.read_text())["mcpServers"]["baton"]["command"] == sys.executable

    agents_md = tmp_path / "AGENTS.md"
    agents_md.write_text("# Project Notes\n")
    assert main([
        "setup", "--client", "agents-md", "--output", str(agents_md),
    ]) == 0
    content = agents_md.read_text()
    assert "# Project Notes" in content
    assert "## Baton Authentication Broker" in content
    assert "baton run <context>" in content


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_setup_updates_only_the_baton_instructions(tmp_path, newline):
    target = tmp_path / "AGENTS.md"
    prefix = (
        "# Project Notes\n\n"
        "See ## Baton Authentication Broker in the example below.\n\n"
        "````markdown\n```\n## Baton Authentication Broker\nAn example.\n````\n\n"
    ).replace("\n", newline).encode()
    old_section = (
        "## Baton Authentication Broker\n\nOld instructions.\n\n"
        "~~~markdown\n## Example heading\n~~~\n"
    ).replace("\n", newline).encode()
    suffix = "\n\n# Project Rules\n\nKeep these rules.\n".replace("\n", newline).encode()
    target.write_bytes(prefix + old_section + suffix)
    argv = ["setup", "--client", "agents-md", "--output", str(target)]

    assert main(argv) == 0
    updated = target.read_bytes()
    assert updated.startswith(prefix)
    assert updated.endswith(suffix)
    assert b"baton run <context>" in updated
    assert b"Old instructions" not in updated
    assert b"Example heading" not in updated

    assert main(argv) == 0
    assert target.read_bytes() == updated


def test_custom_provider_auth_and_context(env, capsys):
    assert main([
        "cred", "add", "api", "--provider", "example-api",
        "--field", "api_key=sample_secret_12345", "--auth", "header:x-api-key",
        "--auth-field", "api_key", "--context", "work", "--state-dir", str(env),
    ]) == 0
    assert main([
        "cred", "add", "cli-only", "--provider", "another-api",
        "--field", "secret=sample_secret_67890", "--auth", "none",
        "--env", "EXAMPLE_TOKEN={secret}", "--context", "work", "--state-dir", str(env),
    ]) == 0
    with Vault(state_dir=env) as vault:
        cred = vault.get_credential("api")
        assert cred.provider == "example-api"
        assert cred.auth == {"scheme": "header", "header": "x-api-key", "field": "api_key"}
        headers, _ = broker.attach_auth(cred, "GET", "https://example.com", {}, b"")
        assert headers["x-api-key"] == "sample_secret_12345"
        assert vault.get_context("work").credentials == ["api", "cli-only"]
    assert "sample_secret" not in capsys.readouterr().out


def test_invalid_auth_name_does_not_store_credential(env, capsys):
    assert main([
        "cred", "add", "api", "--provider", "example-api", "--field", "token=secret",
        "--auth", "header:bad\nname", "--state-dir", str(env),
    ]) == 1
    assert "valid name" in capsys.readouterr().err
    with Vault(state_dir=env) as vault:
        assert vault.list_credentials() == []


def test_cred_add_ctx_and_run(env, capsys):
    token = "ghp_" + "Q" * 36
    assert (
        main(
            [
                "cred",
                "add",
                "gh",
                "--provider",
                "github",
                "--field",
                f"token={token}",
                "--state-dir",
                str(env),
            ]
        )
        == 0
    )
    assert main(["ctx", "add", "work", "--cred", "gh", "--state-dir", str(env)]) == 0

    code = main(
        ["run", "--state-dir", str(env), "work", "--", "sh", "-c", "echo $GH_TOKEN"]
    )
    out = capsys.readouterr().out
    assert code == 0
    assert token not in out
    assert "«baton:redacted»" in out


def test_lease_new_roundtrip(env, capsys):
    main(
        [
            "cred", "add", "gh", "--provider", "github", "--field", "token=ghp_" + "w" * 36,
            "--state-dir", str(env),
        ]
    )
    main(["ctx", "add", "work", "--cred", "gh", "--state-dir", str(env)])
    capsys.readouterr()
    assert main(["lease", "new", "work", "--ttl", "60", "--state-dir", str(env)]) == 0
    token = capsys.readouterr().out.strip()
    assert token.startswith("btn_")


def test_audit_reports_intact_chain(env, capsys):
    main(["status", "--state-dir", str(env)])
    assert main(["audit", "--state-dir", str(env)]) == 0
    assert "intact" in capsys.readouterr().out


def test_run_preserves_child_argument_separator(env, capsys):
    assert main([
        "cred", "add", "api", "--provider", "generic",
        "--field", "token=sample_token_12345", "--state-dir", str(env),
    ]) == 0
    assert main(["ctx", "add", "work", "--cred", "api", "--state-dir", str(env)]) == 0
    capsys.readouterr()

    assert main([
        "run", "--state-dir", str(env), "work", "--",
        sys.executable, "-c", "import sys; print(sys.argv[1:])", "--", "tail",
    ]) == 0
    assert "['--', 'tail']" in capsys.readouterr().out


def test_run_reports_timeouts_with_redacted_partial_output(env, capsys):
    token = "sample_token_12345"
    assert main([
        "cred", "add", "api", "--provider", "generic", "--field", f"token={token}",
        "--state-dir", str(env),
    ]) == 0
    capsys.readouterr()

    assert main([
        "run", "--state-dir", str(env), "--timeout", "1", "api", "--",
        sys.executable, "-c", "import sys, time; print(sys.argv[1], flush=True); time.sleep(3)",
        token,
    ]) == 1

    captured = capsys.readouterr()
    assert "command timed out" in captured.err
    assert "«baton:redacted»" in captured.out
    assert token not in captured.out + captured.err


def test_run_json_redacts_command_arguments(env, capsys):
    token = "sample_token_12345"
    assert main([
        "cred", "add", "api", "--provider", "generic", "--field", f"token={token}",
        "--state-dir", str(env),
    ]) == 0
    capsys.readouterr()

    assert main([
        "run", "--state-dir", str(env), "--json", "api", "--",
        sys.executable, "-c", "pass", token,
    ]) == 0

    captured = capsys.readouterr()
    assert json.loads(captured.out)["argv"][-1] == "«baton:redacted»"
    assert token not in captured.out
    assert captured.err == ""


def test_http_invalid_json_has_friendly_error(env, capsys):
    assert main([
        "http", "missing", "https://example.com", "--body", "{",
        "--state-dir", str(env),
    ]) == 1
    err = capsys.readouterr().err
    assert "--body must be valid JSON" in err
    assert "Traceback" not in err


def test_refresh_flags_store_secrets_in_encrypted_payload(env):
    client_secret = "client_secret_sample_12345"
    refresh_token = "refresh_token_sample_12345"
    assert main([
        "cred", "add", "api", "--provider", "generic",
        "--field", "token=sample_token_12345",
        "--refresh-provider", "oauth2",
        "--refresh-token-url", "https://auth.example.com/token",
        "--refresh-client-secret", client_secret,
        "--refresh-token", refresh_token,
        "--state-dir", str(env),
    ]) == 0
    with Vault(state_dir=env) as vault:
        row = vault.get_credential_row("api")
        assert client_secret not in row["meta"]
        assert refresh_token not in row["meta"]
        cred = vault.get_credential("api")
        assert cred.secret["client_secret"] == client_secret
        assert cred.secret["refresh_token"] == refresh_token


def test_cred_add_reads_piped_stdin_and_field_file_dash(env, monkeypatch):
    from io import StringIO

    class _NonTTY(StringIO):
        def isatty(self) -> bool:
            return False

    monkeypatch.setattr(sys, "stdin", _NonTTY("piped_secret_token_12345\n"))
    assert main([
        "cred", "add", "piped", "--provider", "generic",
        "--field", "token", "--state-dir", str(env),
    ]) == 0

    monkeypatch.setattr(sys, "stdin", _NonTTY("multiline_secret_blob\nline2\n"))
    assert main([
        "cred", "add", "from-dash", "--provider", "generic",
        "--field-file", "token=-", "--state-dir", str(env),
    ]) == 0

    with Vault(state_dir=env) as vault:
        assert vault.get_credential("piped").secret["token"] == "piped_secret_token_12345"
        assert vault.get_credential("from-dash").secret["token"] == "multiline_secret_blob\nline2\n"


def test_cli_json_outputs_and_http_headers(env, monkeypatch, capsys):
    import httpx

    assert main(["status", "--json", "--state-dir", str(env)]) == 0
    status = json.loads(capsys.readouterr().out)
    assert status["hash"] == "blake3"

    assert main(["info", "--json", "--state-dir", str(env)]) == 0
    info = json.loads(capsys.readouterr().out)
    assert "anthropic" in info["presets"]

    assert main([
        "cred", "add", "api", "--provider", "generic",
        "--field", "token=secret_value_12345",
        "--context", "work", "--state-dir", str(env),
    ]) == 0
    capsys.readouterr()

    assert main(["env", "work", "--json", "--state-dir", str(env)]) == 0
    env_data = json.loads(capsys.readouterr().out)
    assert env_data["context"] == "work"

    assert main(["audit", "--json", "--state-dir", str(env)]) == 0
    audit_data = json.loads(capsys.readouterr().out)
    assert audit_data["intact"] is True

    seen_headers = {}

    original_client = httpx.Client

    def handler(request):
        seen_headers.update(request.headers)
        return httpx.Response(200, stream=httpx.ByteStream(b'{"ok":true}'))

    def _Client(**kwargs):
        return original_client(transport=httpx.MockTransport(handler), **kwargs)

    monkeypatch.setattr(broker.httpx, "Client", _Client)
    assert main([
        "http", "work", "http://127.0.0.1/test",
        "-H", "X-Custom: hello",
        "--json", "--state-dir", str(env),
    ]) == 0
    http_out = json.loads(capsys.readouterr().out)
    assert http_out["status"] == 200
    assert seen_headers["x-custom"] == "hello"


def test_cred_import_from_files_and_env(env, tmp_path, monkeypatch, capsys):
    aws_dir = tmp_path / ".aws"
    aws_dir.mkdir()
    aws_creds = aws_dir / "credentials"
    aws_creds.write_text(
        "[work]\naws_access_key_id = AKIA" + "W" * 16 + "\naws_secret_access_key = " + "s" * 40 + "\n"
    )
    assert main([
        "cred", "import", "aws",
        "--name", "aws-work",
        "--profile", "work",
        "--from-path", str(aws_creds),
        "--context", "work",
        "--state-dir", str(env),
    ]) == 0

    gh_hosts = tmp_path / "hosts.yml"
    gh_hosts.write_text("github.com:\n    oauth_token: ghp_" + "h" * 36 + "\n    user: octo\n")
    assert main([
        "cred", "import", "github",
        "--from-path", str(gh_hosts),
        "--context", "work",
        "--state-dir", str(env),
    ]) == 0

    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-api03-" + "z" * 86)
    assert main([
        "cred", "import", "anthropic",
        "--context", "work",
        "--state-dir", str(env),
    ]) == 0

    with Vault(state_dir=env) as vault:
        assert vault.get_credential("aws-work").secret["access_key_id"].startswith("AKIA")
        assert vault.get_credential("github").secret["user"] == "octo"
        assert vault.get_credential("anthropic").secret["token"].startswith("sk-ant-api03-")
        assert vault.get_context("work").credentials == ["aws-work", "github", "anthropic"]
    capsys.readouterr()


@pytest.mark.parametrize(("provider", "source", "variables"), [
    ("github", "github.com:\n    oauth_token:\n    user: octo\n", {"GH_TOKEN": "ambient-token"}),
    ("aws", "[other]\n", {
        "AWS_ACCESS_KEY_ID": "AKIA" + "W" * 16,
        "AWS_SECRET_ACCESS_KEY": "s" * 40,
    }),
    ("npm", "registry=https://registry.npmjs.org/\n", {"NPM_TOKEN": "ambient-token"}),
    ("huggingface", "\n", {"HF_TOKEN": "ambient-token"}),
    ("pypi", "[pypi]\npassword =\n", {"UV_PUBLISH_TOKEN": "ambient-token"}),
])
def test_import_uses_only_the_selected_file(
    env, tmp_path, monkeypatch, capsys, provider, source, variables
):
    for name, value in variables.items():
        monkeypatch.setenv(name, value)
    target = tmp_path / "credentials"
    target.write_text(source, encoding="utf-8")

    assert main(["import", provider, "--from-path", str(target), "--state-dir", str(env)]) == 1
    assert str(target) in capsys.readouterr().err
    with Vault(state_dir=env) as vault:
        assert vault.list_credentials() == []


def test_import_rejects_a_source_without_a_provider(env, monkeypatch, capsys):
    def unexpected_import():
        pytest.fail("bulk import ran with a single-provider option")

    monkeypatch.setattr("baton_auth.importer.import_all", unexpected_import)
    assert main(["cred", "import", "--from-env", "GH_TOKEN", "--state-dir", str(env)]) == 1
    assert "require a single provider" in capsys.readouterr().err


def test_aws_import_does_not_fall_back_when_a_named_profile_is_missing(
    env, tmp_path, monkeypatch, capsys
):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIA" + "W" * 16)
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "s" * 40)

    assert main(["import", "aws", "--profile", "work", "--state-dir", str(env)]) == 1
    assert "profile 'work'" in capsys.readouterr().err
    assert main(["import", "aws", "--state-dir", str(env)]) == 0


def test_bulk_import_continues_past_unreadable_credentials(env, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(importer, "_AUTO_IMPORT_ORDER", ("aws", "npm", "docker", "openai"))
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("OPENAI_API_KEY", "openai-fixture-token")
    aws = tmp_path / ".aws" / "credentials"
    aws.parent.mkdir()
    aws.write_text("aws_secret_access_key = fixture-secret\n", encoding="utf-8")
    (tmp_path / ".npmrc").write_bytes(b"\xff")
    docker = tmp_path / ".docker" / "config.json"
    docker.parent.mkdir()
    docker.write_text('{"auths": fixture-secret}', encoding="utf-8")

    assert main(["import", "--state-dir", str(env)]) == 0
    output = capsys.readouterr()
    assert "imported openai" in output.out
    assert "fixture-secret" not in output.out + output.err
    with Vault(state_dir=env) as vault:
        assert [row["name"] for row in vault.list_credentials()] == ["openai"]


def test_explicit_import_reports_a_malformed_ini_without_echoing_its_contents(env, tmp_path, capsys):
    source = tmp_path / "credentials"
    source.write_text("aws_secret_access_key = local-fixture-secret\n", encoding="utf-8")

    assert main(["import", "aws", "--from-path", str(source), "--state-dir", str(env)]) == 1
    error = capsys.readouterr().err
    assert str(source) in error
    assert "invalid INI configuration" in error
    assert "local-fixture-secret" not in error


def test_docker_import_looks_past_malformed_auth_entries(env, tmp_path):
    source = tmp_path / "config.json"
    source.write_text(json.dumps({"auths": {
        "broken.example": {"auth": "@bad-padding"},
        "empty.example": {"auth": base64.b64encode(b"user:").decode()},
        "valid.example": {"auth": base64.b64encode(b"user:pass:word").decode()},
    }}), encoding="utf-8")

    assert main(["import", "docker", "--from-path", str(source), "--state-dir", str(env)]) == 0
    with Vault(state_dir=env) as vault:
        assert vault.get_credential("docker").secret == {
            "registry": "valid.example", "username": "user", "password": "pass:word",
        }


def test_github_import_uses_local_config_if_gh_times_out(env, tmp_path, monkeypatch):
    def time_out(argv, **kwargs):
        raise subprocess.TimeoutExpired(argv, kwargs["timeout"])

    monkeypatch.setattr(importer.subprocess, "run", time_out)
    monkeypatch.setenv("GH_CONFIG_DIR", str(tmp_path))
    (tmp_path / "hosts.yml").write_text(
        "github.com:\n    user: octo\n    oauth_token: github-fixture-token\n", encoding="utf-8"
    )

    assert main(["import", "github", "--state-dir", str(env)]) == 0
    with Vault(state_dir=env) as vault:
        assert vault.get_credential("github").secret["token"] == "github-fixture-token"


def test_zero_ceremony_add_run_http_and_list(env, monkeypatch, capsys):
    from io import StringIO
    import httpx

    class _NonTTY(StringIO):
        def isatty(self) -> bool:
            return False

    # `baton add github` infers provider=github and prompts/reads `token` automatically
    monkeypatch.setattr(sys, "stdin", _NonTTY("ghp_" + "k" * 36 + "\n"))
    assert main(["add", "github", "--state-dir", str(env)]) == 0

    # `baton run -- ...` without naming a context uses the sole credential
    assert main([
        "run", "--state-dir", str(env), "--",
        "sh", "-c", "test -n \"$GH_TOKEN\" && echo zero_ceremony_ok",
    ]) == 0
    assert "zero_ceremony_ok" in capsys.readouterr().out

    # `baton http URL` without naming a context auto-matches by host
    monkeypatch.setattr(broker, "validate_target_url", lambda *_a, **_kw: ["93.184.216.34"])

    original_client = httpx.Client

    def _Client(**kwargs):
        return original_client(transport=httpx.MockTransport(
            lambda _: httpx.Response(200, stream=httpx.ByteStream(b'{"login":"octo"}'))
        ), **kwargs)

    monkeypatch.setattr(broker.httpx, "Client", _Client)
    assert main([
        "http", "https://api.github.com/user", "--json", "--state-dir", str(env),
    ]) == 0
    resp = json.loads(capsys.readouterr().out)
    assert resp["status"] == 200
    assert resp["credential"] == "github"

    # `baton list --json` returns credentials and contexts
    assert main(["list", "--json", "--state-dir", str(env)]) == 0
    listed = json.loads(capsys.readouterr().out)
    assert len(listed["credentials"]) == 1

from conftest import call_whoami, exchange, sign_in, whoami_text


def test_full_flow_then_tool(client):
    reg, verifier, back = sign_in(client)
    assert back["state"] == "claude-state"
    r = exchange(client, reg, back["code"], verifier)
    assert r.status_code == 200, r.text
    assert whoami_text(call_whoami(client, r.json()["access_token"])) == "mark@example.com|oauth"

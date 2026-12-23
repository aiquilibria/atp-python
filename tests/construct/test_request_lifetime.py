"""A Construct refuses a signed request whose exp is more than 300 seconds after its iat
(spec v0.3 §7.5 check 3, §13.4), and the SDK issues none."""

import json

from atp.core.proof import new_task_id
from atp.core.signed_requests import SignedEnvelopes, http_headers
from atp.core.ucan import sign_invocation

from .test_runtime import ARGS, CRM, open_crm


def signed_call(gateway, agent, chain, a_task, clock, seconds):
    iat = int(clock())
    invocation = sign_invocation(
        agent.key,
        iss=agent.did,
        sub=chain[0].sub,
        aud=gateway.construct.did,
        cmd=CRM,
        args=ARGS,
        prf=[d.cid for d in chain],
        iat=iat,
        exp=iat + seconds,
        meta={"atp": {"caller_task_id": a_task, "root_task_id": chain[0].atp_meta["root_task_id"]}},
    )
    headers = http_headers(SignedEnvelopes.of(invocation, chain))
    headers["content-type"] = "application/json"
    return headers, json.dumps(ARGS).encode()


async def test_a_request_living_over_300_seconds_is_refused(gateway, agent, clock):
    opened = await open_crm(gateway, agent, clock)
    a_task = new_task_id()
    for seconds in (301, 600):
        headers, body = signed_call(gateway, agent, opened.delegations, a_task, clock, seconds)
        status, answer = await gateway.call(headers, body)
        assert status != 200
        assert "300" in json.dumps(answer)
    assert gateway.construct.task_record(opened.task_id)["uses"] == []
    # The same request living 300 seconds is served.
    headers, body = signed_call(gateway, agent, opened.delegations, a_task, clock, 300)
    status, _ = await gateway.call(headers, body)
    assert status == 200

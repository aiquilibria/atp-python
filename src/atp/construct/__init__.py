"""
ATP Construct runtime — spec v0.3 §4.3, §8.5, §9.5

A Construct grants its operator's capabilities to the agents it invokes and serves
them, recording every use as a Task when it occurs. The runtime depends only on
ports (``atp.construct.ports``); ``atp.construct.local`` and ``atp.construct.aws``
(extra ``aws``) supply them.

    construct = Construct(client=client, signer=key, kv=kv, objects=objects,
                          secrets=secrets, scheduler=scheduler, routes=routes)
    await construct.start("gateway", url="https://gateway.example.com")
    app = ConstructApp(construct)          # the one entry point
    closed = await construct.run_task(agent, request, grants, deadline=deadline)
"""

from atp.construct.app import ConstructApp, asgi
from atp.construct.forward import (
    ForwardContext,
    Forwarded,
    Forwarder,
    HttpProxy,
    Link,
    McpProxy,
    command_path,
    path_tool,
    tool_name,
)
from atp.construct.openapi import OpenApiProxy
from atp.construct.ports import (
    ConditionFailedError,
    HttpRequest,
    HttpResponse,
    Item,
    KeyValueStore,
    ObjectStore,
    Scheduler,
    SecretStore,
    Signer,
)
from atp.construct.runtime import (
    AgentTarget,
    ClosedTask,
    Construct,
    Grant,
    OmissionReport,
    OpenedTask,
    PermittedCapability,
    Route,
    ServeBusyError,
    ServeDeniedError,
    ServedUse,
    ServeError,
    Settings,
    response_context,
    routes_from_config,
)
from atp.construct.stores import KVReplayCache, ObjectProofStore

__all__ = [
    "AgentTarget",
    "ClosedTask",
    "ConditionFailedError",
    "Construct",
    "ConstructApp",
    "ForwardContext",
    "Forwarded",
    "Forwarder",
    "Grant",
    "HttpProxy",
    "HttpRequest",
    "HttpResponse",
    "Item",
    "KVReplayCache",
    "KeyValueStore",
    "Link",
    "McpProxy",
    "ObjectProofStore",
    "ObjectStore",
    "OmissionReport",
    "OpenApiProxy",
    "OpenedTask",
    "PermittedCapability",
    "Route",
    "Scheduler",
    "SecretStore",
    "ServeBusyError",
    "ServeDeniedError",
    "ServeError",
    "ServedUse",
    "Settings",
    "Signer",
    "asgi",
    "command_path",
    "path_tool",
    "response_context",
    "routes_from_config",
    "tool_name",
]

"""
ATP Construct runtime — spec v0.3 §4.3, §8.5, §9.5

A Construct acts for its principal, the party that invokes it: it gives the agents it
invokes access to the principal's attached servers — by signing UCAN delegations for an
ATP agent, or by issuing a bearer token to an agent that is not ATP-compliant — serves
each server at its own MCP endpoint (``/mcp<cmd>``), and records every call as a Task
when it occurs. The runtime depends only on ports (``atp.construct.ports``);
``atp.construct.local`` supplies them on one computer (SQLite, files, environment
variables), and any other backend may.

    construct = Construct(client=client, signer=key, kv=kv, objects=objects,
                          secrets=secrets, scheduler=scheduler, routes=routes)
    await construct.start("gateway", url="https://gateway.example.com")
    app = ConstructApp(construct)          # the one entry point (asgi(app) to serve it)
    closed = await construct.run_task(agent, request, grants, deadline=deadline)
"""

from atp.construct.app import ConstructApp, HttpApp, Mount, asgi
from atp.construct.forward import (
    ForwardContext,
    Forwarded,
    Forwarder,
    HttpProxy,
    Link,
    McpProxy,
)
from atp.construct.openapi import OpenApiProxy
from atp.construct.ports import (
    ConditionFailedError,
    HttpRequest,
    HttpResponse,
    Item,
    KeyValueStore,
    ObjectStore,
    ProofReplica,
    ReplicaError,
    Scheduler,
    SecretStore,
    Signer,
    StoredObject,
)
from atp.construct.runtime import (
    AgentTarget,
    ClosedTask,
    Construct,
    Grant,
    IssuedToken,
    LenientAddressError,
    LocalServerLimitError,
    OmissionReport,
    OpenedTask,
    ProofNotReplicatedError,
    Route,
    ServeBusyError,
    ServeDeniedError,
    ServedUse,
    ServeError,
    Settings,
    TokenAccess,
    TokenInvalidError,
    UnknownToolError,
    response_context,
    routes_from_config,
)
from atp.construct.stdio import StdioServer
from atp.construct.stores import KVReplayCache, ObjectProofStore, TokenStore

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
    "HttpApp",
    "HttpProxy",
    "HttpRequest",
    "HttpResponse",
    "Item",
    "IssuedToken",
    "KVReplayCache",
    "KeyValueStore",
    "LenientAddressError",
    "LocalServerLimitError",
    "Link",
    "McpProxy",
    "Mount",
    "ObjectProofStore",
    "ObjectStore",
    "OmissionReport",
    "OpenApiProxy",
    "OpenedTask",
    "ProofNotReplicatedError",
    "ProofReplica",
    "ReplicaError",
    "Route",
    "Scheduler",
    "SecretStore",
    "ServeBusyError",
    "ServeDeniedError",
    "ServeError",
    "ServedUse",
    "Settings",
    "Signer",
    "StdioServer",
    "StoredObject",
    "TokenAccess",
    "TokenInvalidError",
    "TokenStore",
    "UnknownToolError",
    "asgi",
    "response_context",
    "routes_from_config",
]

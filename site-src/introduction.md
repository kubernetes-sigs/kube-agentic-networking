# Introduction

The continuous evolution of the AI ecosystem has led to the emergence of agent-based development, a paradigm in which autonomous AI agents execute intricate tasks. This transformation is fostering the development of "AI-first" protocols, such as the Model Context Protocol (MCP) and A2A, which diverge significantly from conventional protocols.

Agents in a sense are microservices for AI. They are self-contained, autonomous units of work that can be composed to build complex applications. These agents, and the tools they use to perform their functions, are becoming ubiquitous. They can run anywhere: on-premises, in traditional hyperscaler cloud environments (like Kubernetes or serverless functions), on new cloud platforms (neoclouds), or across the public internet.

This distributed nature, combined with the new communication patterns of "AI-first" protocols, introduces novel security and governance challenges. Unlike traditional REST APIs, these protocols require integration with AI safety and security models in addition to conventional security measures. This is because agents can act autonomously, potentially with significant impact. It is therefore essential for Kubernetes to provide a consistent API for a well-governed, secure, and auditable flow of communication:

- From agents in Kubernetes to agents in the cluster and remote agents anywhere.

- From agents running anywhere to agents in Kubernetes.

- For agents in Kubernetes to access tools anywhere.

## Goals

This subproject aims to deliver the following:

**Core Capabilities**

-   Provide standardized APIs for secure, governed communication between agents, tools, and potentially LLMs across Kubernetes cluster boundaries (ingress, egress, and east-west traffic)

-   Attempt to design APIs around user-facing goals (e.g., "Agent A can communicate with Tool B") rather than protocol-specific constructs, ensuring adaptability as new AI-first protocols emerge alongside MCP and A2A

-   Enable protocol-aware networking capabilities where necessary (e.g., MCP tool-level authorization) while keeping core APIs protocol-agnostic and future-proof

-   Establish agent identity and authentication mechanisms that allow agents to be uniquely identified and verified across network boundaries


**Security & Governance**

-   Define authorization policies that control which agents can communicate with other agents, tools, and LLMs at a granular level (e.g., specific MCP tool functions)

-   Integrate AI safety and security extension points to support external authentication, authorization, and policy enforcement decisions

-   Provide auditable traffic management capabilities (rate limiting, access controls) suitable for autonomous agent workloads


**Ecosystem Integration**

-   Maintain alignment and collaboration with Gateway API, Gateway Inference Extension, WG AI Gateway, and WG AI Integration

-   Design APIs extensible enough for diverse implementations (service meshes, gateways, future architectures)

<div style="display: flex; justify-content: center; margin: 2rem 0;">
  <img src="../images/diagram.svg" alt="Architecture Diagram" style="max-width: 100%; height: auto;" />
</div>


## API Resources

### Tool Authorization API in Agentic Networking

This defines authorization policies for tool access from AI agents running inside a Kubernetes cluster to MCP servers running in the Kubernetes cluster or outside of the Kubernetes cluster.

- [API Proposal](https://github.com/kubernetes-sigs/kube-agentic-networking/blob/main/docs/proposals/0008-ToolAuthAPI.md)

The API introduces 2 new CRDs:

- [XBackend](https://github.com/kubernetes-sigs/kube-agentic-networking/blob/main/api/v0alpha0/backend_types.go) (`agentic.networking.x-k8s.io/v0alpha0`): describes a backend in agentic networking.
- [XAccessPolicy](https://github.com/kubernetes-sigs/kube-agentic-networking/blob/main/api/v1alpha2/accesspolicy_types.go) (`agentic.networking.x-k8s.io/v1alpha2`): describes who can access what in relation to agentic networking backends or Gateways. The v1alpha2 API is the storage version. v1alpha1 is no longer served, and v0alpha0 is only served for compatibility and should not be used for new policies. The v1alpha1 `mcp` block has been removed; match MCP tools with `authorization.headers` or `authorization.cel` instead.

Key v1alpha2 concepts:

- `spec.action`: `Allow` (inline authorization in rules) or `ExternalAuth` (delegate to `spec.externalAuth`).
- Tool allowlists use `authorization.type: Inline` with `headers` that match the MCP request headers (for example, `Mcp-Method: tools/call` and `Mcp-Name` listing tool names), not a flat `tools:` list on rules.
- See the [API reference](reference/spec/) and [quickstart](guides/quickstart/README.md) for current examples.

#### MCP header matching

MCP requests carry their method and, for `tools/call`, the tool name in standard HTTP headers.
In `spec.rules[].authorization.headers`, match `Mcp-Method` against the MCP method and `Mcp-Name`
against the tool name. `Mcp-Name` applies to `tools/call` and `prompts/get` (the `name` parameter), and to
`resources/read`, `resources/subscribe` and `resources/unsubscribe` (the `uri` parameter). Base protocol methods such as
`initialize` and `tools/list` carry no `Mcp-Name`, so allow them with a separate rule that
matches `Mcp-Method`.

```yaml
authorization:
  type: Inline
  headers:
  - name: Mcp-Method
    value: tools/call
  - name: Mcp-Name
    type: RegularExpression
    value: "^(get-sum|echo)$"
```

## Who is working on this project?

Kube Agentic Networking is a [SIG Network](https://github.com/kubernetes/community/tree/master/sig-network) project.
In addition to the [evolving prototype](guides/quickstart/README.md),
we expect the set of APIs to be broadly implemented in the near future.
If you are interested in becoming a [contributor](https://github.com/kubernetes-sigs/kube-agentic-networking/graphs/contributors)
or building an implementation of the APIs, then don't hesitate to [get involved](https://github.com/kubernetes-sigs/kube-agentic-networking/blob/main/CONTRIBUTING.md).

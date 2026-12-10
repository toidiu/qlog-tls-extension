---
title: "QLOG extension for TLS events"
abbrev: "qlog-tls"
category: info

docname: draft-huitema-quic-qlog-tls-latest
submissiontype: IETF  # also: "independent", "editorial", "IAB", or "IRTF"
number:
date:
consensus: true
v: 3
area: "Web and Internet Transport"
workgroup: "QUIC"
keyword:
 - QUIC
 - TLS
 - QLOG
venue:
  group: "QUIC"
  type: "Working Group"
  mail: "quic@ietf.org"
  github: "huitema/qlog-tls-extension"

author:
 -
    fullname: Christian Huitema
    organization: Private Octopus Inc.
    email: huitema@huitema.net

normative:

   RFC9000:
   RFC9001:
   RFC9846:

   I-D.ietf-quic-qlog-main-schema:

informative:

...

--- abstract

When logging QUIC connections using QLOG, we want to capture TLS events
that help understand the behavior of the connection, such as for
example SNI selection or ALPN negotiation. This draft lists the
relevant events and proposes logging extensions.

--- middle

# Introduction {#intro}

This document defines a qlog event schema (Section 8 of
{{I-D.ietf-quic-qlog-main-schema}})
containing concrete events for the TLS events impacting
QUIC connections {{RFC9000}}. QUIC uses TLS 1.3 ({{RFC9846}}) as defined in {{RFC9001}}.
In addition to session establishment and key negotiation, QUIC connections
use elements like Service Name Identification (SNI) or Application
Layer Protocol Name (ALPN) that are obtained through the TLS exchange.

The event namespace with identifier tls is defined; see {{event-schema}}.
In this namespace multiple events derive from the qlog abstract Event
class (Section 7 of {{I-D.ietf-quic-qlog-main-schema}}), each extending
the data field and defining their name field values and semantics.
The data types that the events use are defined in {{data-types}}


# Conventions and Definitions

{::boilerplate bcp14-tagged}

# Event Schema Definition {#event-schema}

This document describes how the core TLS protocol and selected extensions can be
expressed in qlog using a newly defined event schema. Per the requirements in
(Section 8 of {{I-D.ietf-quic-qlog-main-schema}}), this document registers the
tls namespace. The event schema URI is `urn:ietf:params:qlog:events:tls`.


## Draft Event Schema Identification

This section is to be removed before publishing as an RFC.

Only implementations of the final, published RFC can use the events
belonging to the event schema with the URI
urn:ietf:params:qlog:events:tls.  Until such an RFC exists,
implementations MUST NOT identify themselves using this URI.

Implementations of draft versions of the event schema MUST append the
string "-" and the corresponding draft number to the URI.  For
example, draft 00 of this document is identified using the URI
urn:ietf:params:qlog:events:tls-00.

# QUIC Event Overview

TODO: fill in the names of other events besides ALPN

{{tls-events}} summarizes the name value of each event type that is defined in
this specification.

| Name value                            | Importance |  Definition |
|:--------------------------------------|:-----------| :------------|
| tls:initiated                | Core       | {{tls-initiated}} |
| tls:alpn_information         | Core       | {{tls-alpninformation}} |
{: #tls-events title="TLS Events"}

QUIC events extend the `$ProtocolEventData` extension point defined in
{{Section 8.2 of I-D.ietf-quic-qlog-main-schema}}. Additionally, they allow for direct extensibility by their use of
per-event extension points via the `$$` CDDL "group socket" syntax, as also
described in {{Section 8.2 of I-D.ietf-quic-qlog-main-schema}}.

~~~ cddl
TTLSEventData = TLSALPNInformation

$ProtocolEventData /= TLSEventData
~~~
{: #quicevent-data-def title="TLSEventData definition and ProtocolEventData
extension"}

The concrete TLS event types are further defined below, their type identifier
is the heading name. The subdivisions in sections on Connectivity, Transport,
Security, and Recovery are purely for readability.

# TLS Events {#tls-ev}

This spec supports TLS 1.2 (0x0303) and TLS 1.3 (0x0304). 
TODO: fill in other events besides ALPN

## initiated {#tls-initiated}

// overview of the event
The `initiated` qlog event logs the Client's attempt at opening a new TLS connection. The event has Core importance level.

// Describe CH, what it is and why its important
A Client starts a new TLS connection by sending a ClientHello to the Server. The ClientHello contains the Client's preferences, which are used to negotiate the secure TLS connection. An application MUST emit this event.

// Fields
An Application MUST log the `supported_versions` field. This is the list of TLS versions a Client is willing to negotiate. In TLS 1.2, this value comes from the `client_version` field. In TLS 1.3, the value is sent in the SupportedVersions Extension.

// sni and alpn
The ALPN indicates the application protocol (h2, h3, moq) that the client is willing to use. The SNI allows a server to server many hostnames on the same IP and port. The ALPN and SNI are optional fields in TLS and the Application MAY emit the `alpn` and `sni` fields.

// sent_timestamp and hrr_reply
A Server may ask the Client to resend its ClientHello by sending a HellyRetryRequest. This is done to negotiate different security parameters at the cost of an additional 1-RTT penalty to connection establishment. For example, a HRR might be sent when the Server wishes to connect via a different KEX algorithm than the one the Client offered key share for. Applications MAY emit `hrr_reply` and `ch_process_time`. The `hrr_reply` is used to indicate that the `initiated` event was in response to a Server's HRR. Since the cost of HRR is an extra 1-RTT, `ch_process_time` can be used to measure the delay due to the HRR mechanism. The primary use of `ch_process_time` time is to capture the delta between the first CH and the HRR CH. For this reason process be when the TLS message is processed by the endpoint or when it was sent/recv if that is easier.

~~~ cddl
TLSInitiated = {
    // https://datatracker.ietf.org/doc/html/rfc9846#name-mandatory-to-implement-exte
    // https://datatracker.ietf.org/doc/html/rfc9846#supported-versions
    supported_versions: [hex]

    // https://datatracker.ietf.org/doc/html/rfc7301
    ?alpn: [string | bytes]
    
    // https://datatracker.ietf.org/doc/html/rfc6066#section-3
    ?sni: [string | bytes]
    
    ?hrr_reply: bool
    ?ch_process_time: int
}

TLSVersion {
  0x0303 | 0x0304
}
~~~
{: #tls-initated-def title="TLSInitiated definition"

## Other
// SH
accepted {
    tls_version selected
    alpn selected
    sni selected
}

// Alert
failed {
    error_msg
    error code
    fatal
}

// HRR
hrr {
    selected_group
    ech confirmation
}

## alpn_information {#tls-alpninformation}

The `alpn_information` event supports Application-Layer Protocol Negotiation
(ALPN) over the QUIC transport; see {{?RFC7301}} and {{Section 8.1 of
RFC9001}}. It has Core importance level.

QUIC endpoints are configured with a list of supported ALPN identifiers. During
the TLS handshake, the client sends its list, and the server chooses one
identifier from both lists and sends it back. If no match is found, the
connection is closed.

ALPN identifiers are byte sequences, which are often valid UTF-8. The
`ALPNIdentifier` type can hold either form: `byte_value` holds the raw bytes,
and `string_value` holds the identifier as text. Implementations SHOULD log at
least one form and MAY log both.

~~~ cddl
TLSALPNInformation = {
    ? server_alpns: [* ALPNIdentifier]
    ? client_alpns: [* ALPNIdentifier]
    ? chosen_alpn: ALPNIdentifier

    * $$tls-alpninformation-extension
}

ALPNIdentifier = {
  ? byte_value: hexstring
  ? string_value: text
}
~~~
{: #tls-alpninformation-def title="TLSALPNInformation definition"}

A client usually logs this event twice: first with `client_alpns` when it
offers its list, then with `chosen_alpn` when it learns the server's choice. It
can instead log a single event with both fields once it learns the choice.

A server logs this event once, after it chooses, with `client_alpns`,
`server_alpns`, and `chosen_alpn`.


# TLS Data Type Definitions {#data-types}

TODO.

# Security Considerations {#security}

TODO Security


# IANA Considerations {#iana}

This document registers a new entry in the "qlog event schema URIs"
registry, which was created in Section 15 of {{I-D.ietf-quic-qlog-main-schema}}):

   Event schema URI:  urn:ietf:params:qlog:events:tls

Event-types: TODO. List the new events that are created here.

Description:  Event definitions related to the use of TLS 1.3 ({{RFC9846}}) as defined in {{RFC9001}}.


--- back

# Acknowledgments
{:numbered="false"}

TODO acknowledge.

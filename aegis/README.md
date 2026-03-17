# Aegis Agent - AI-Enabled Guard for Integrated Security

Aegis is a comprehensive security automation system that automatically identifies, triages, fixes, and validates security vulnerabilities across multiple domains: SAST, DAST, SCA, Secrets, and IaC.

## Architecture

```
                    ┌─────────────────────────┐
                    │   Orchestrator (O-1)    │
                    │  (Single Entry Point)   │
                    └────────────┬────────────┘
                                 │
         ┌───────────────────────┼───────────────────────┐
         │                       │                       │
    ┌────▼────┐           ┌─────▼─────┐           ┌─────▼─────┐
    │  SAST   │           │   DAST    │           │   SCA     │
    │ Cluster │           │ Cluster   │           │ Cluster   │
    └─────────┘           └───────────┘           └───────────┘
    ┌────┬────┐           ┌────┬────┐           ┌────┬────┐
    │S-1 │S-2 │           │D-1 │D-2 │           │C-1 │C-2 │
    │Triage│Fix │           │Triage│Fix │           │Triage│Fix │
    │S-3     │           │D-3     │           │C-3     │
    │Valid.  │           │Valid.  │           │Valid.  │
    └────────┘           └────────┘           └────────┘

    ┌─────────┐           ┌───────────┐
    │ Secrets │           │   IaC     │
    │ Cluster │           │ Cluster   │
    └─────────┘           └───────────┘
    ┌────┬────┐           ┌────┬────┐
    │K-1 │K-2 │           │I-1 │I-2 │
    │Triage│Fix │           │Triage│Fix │
    │K-3     │           │I-3     │
    │Valid.  │           │Valid.  │
    └────────┘           └────────┘

         ┌────────────────────────────────────┐
         │     Shared Services                │
         │  ┌──────────┐  ┌────────────┐      │
         │  │ Escalation │  │   Applier  │      │
         │  │   (ESC)  │  │   (APP)    │      │
         │  └──────────┘  └────────────┘      │
         │           │                      │
         │      ┌────▼────┐                 │
         │      │  LRN    │                 │
         │      │ (Learning│                 │
         │      │ & Report)│                 │
         └────────────────────────────────────┘
```

## Agents

### Domain Clusters (5)

| Cluster | Description |
|---------|-------------|
| SAST    | Static Application Security Testing |
| DAST    | Dynamic Application Security Testing |
| SCA     | Software Composition Analysis |
| Secrets | Secret detection and rotation |
| IaC     | Infrastructure as Code validation |

### Shared Services (3)

| Agent | Description |
|-------|-------------|
| O-1   | Orchestrator - entry point, deduplication, routing |
| ESC   | Escalation - handles high-risk and complex findings |
| APP   | Applier - writes fixes to GitLab repository |
| LRN   | Learning - tracks decisions, improves models |

## Quick Start

```bash
# Install dependencies
pip install -e ".[dev,sast,dast,sca,secrets,iac]"

# Run the orchestrator
python -m aegis.orchestration.main
```

## Configuration

See `config/.env.example` for configuration options.

## License

MIT License

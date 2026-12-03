# Production AWS (`ap-southeast-7` Thailand) Deployment Reference

For multi-tenant commercial deployments requiring high availability and strict Thailand PDPA / Computer Crime Act B.E. 2560 compliance:

1. **Compute & Horizontal Scaling:**
   - Deploy containerized `thai-ai-gateway` on **Amazon ECS (Fargate)** or **Amazon EKS** across 2+ AZs in `ap-southeast-7` (Bangkok) with CPU-based Auto Scaling (`min: 2`, `max: 12`).
2. **Distributed State (Multi-Replica):**
   - Point `GatewayStore` to **Amazon RDS for PostgreSQL (Multi-AZ)** in private subnets for OUs, Users, Virtual Keys, Policies, Usage Ledger, and Takedown Registry.
   - Point `SlidingWindowRateLimiter` and `SemanticResponseCache` to **Amazon ElastiCache for Redis** (`cluster` + TLS + AUTH) for sub-millisecond shared RPM limiting and cache hits across all gateway replicas.
3. **Immutable Computer Crime Act Section 26 Log Archive:**
   - Configure `AUDIT_S3_BUCKET` with **S3 Object Lock (COMPLIANCE mode)** and Lifecycle rules retaining traffic logs (`user_id`, `ou_id`, `key_prefix`, `source_ip`, `timestamp_ict`, `action`, `statutes`, `record_hash`) for **90 days minimum** and up to **2 years (730 days)** when `legal_hold = true` is set by an administrator or competent official order.
4. **Private LLM Endpoints:**
   - Attach an AWS PrivateLink Interface VPC Endpoint for `bedrock-runtime.ap-southeast-7.amazonaws.com` so Tier-1 regulated traffic never traverses the public internet.

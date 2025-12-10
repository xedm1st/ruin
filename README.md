# Ruin 
Be inspired by Nuclei but add stateful, adaptive and more intelligent scanning. Make template creation easy, auto generate base templates + human refine. Provide risk-based priorization and confidence scoring.
## Goals
### Template language
Expressive, deterministic, easy to write and compile to an AST.

#### Format
YAML for human-readability but compile to a typed AST for execution.

```yaml
id: cve-202X-xxxx
info:
  name: Example multi-step CSRF
  author: you
  severity: high
  tags: [csrf, logic]
flow:
  - id: step-login
    request:
      method: POST
      path: /login
      body: "user=admin&pass=admin"
    extract:
      - name: session
        regex: "session=([A-Za-z0-9-_]+)"
  - id: step-change
    request:
      method: POST
      path: /user/change-email
      headers:
        Cookie: "session={{vars.session}}"
      body: "email=attacker@example.com"
    match:
      - type: status
        code: 200
      - type: body_contains
        value: "email updated"
  - id: step-proof
    proof:
      body: "email=attacker@example.com"
      type: http_request
```
##### Template features
- Variables and interpolation: `{{vars.session}}` variables from extracts, previous steps, or fingerprinting.
- Extractors: `regex`, `jsonpath`, `xpath`, `header`, `cookie`,`js`(rhai?).
- Matchers: By status code, body contains / not contains, regex capture present, structural diff, timing (timing attacks), fuzzy similarity (Levenshtein / Jaccard) for UI comparisons.
- Control flow:
    - Conditional steps: `when: "{{vars.session}}" != null`.
    - Loops (limited and safe): e.g. Iterate lists of endpoints from discover step.
- Scripts: Small rhai snippets to transform data or compute payloads.
- Meta:
    - `safe_mode: true` to prevent destructive steps.
    - `sandbox_requirements`: cpu/memory/timeouts.

### Multi-step attack flows
#### Execution model
- Template compiles to ordered steps.
- Each step executes sequentially within a single FlowContext.
- Side-effects (like cookies, session tokens) are stored in the context.
##### Example attack flow
- Fingerprint target (headers, server banners).
- Discovery: GET `/` and `/robots.txt` to find candidate endpoints.
- Auth attempt: POST to `/login` with credentials; extract cookie.
- Use extracted token in a request that would exploit a logic flow.
- Proof step: Attempt to read a resource or cause a benign state change. Capture proof.
- Cleanup.
### AI-Assisted Adaptive Scanning
Start with heuristics and lightweight models.
#### Fingerprint pipeline
- Collect: headers, cookies, server banner, common paths, page content.
- Feature vector (example): `["server:nginx", "x-powered-by: express", "has-graphql-schema:true", "html_title:WordPress"]`.
- Classifier:
    - Start with rules (regex-based signature DB).
    - Add a small supervised classifier later (e.g., decision tree / logistic regression) trained on labeled examples to map signatures -> likely techs.
- Use results to filter templates: only run relevant templates for detected techs.
#### Adaptive strategy examples
- If fingerprint says `WordPress` then run WordPress-specific flows (WP XML-RPC, plugin paths).
- If discovery shows many `/api/` endpoints,
 switch to API mode: add JSON fuzzing, authentication tests.
- Measure response behaviour: when an endpoint tends to return 5xx under heavy load, reduce concurrency or use slower probing.

#### ML approaches
- Rules first: a curated signature DB.
- Lightweight ML: train small models (decision trees), export as JSON rules, loaded into RUST. Or train and embed a small model using some library in Rust like `linfa`.
- Reinforcement flavor: reward templates that produce high confidence findings, prefer them on similar targets later.
### On-the-fly Template builder
#### Two-step UX
1. Auto-discover: Crawl starting URL, identify endpoints, parameters, headers, forms, JSON endpoints.
2. Auto-generate templates:
    - Create baseline request templates for each endpoint.
    - Suggest likely injection points (URL params, JSON fields, headers).
    - Provide payload suggestions based on endpoint type (HTML -> XSS; JSON -> JSON injections; URL -> path traversal).
#### Details
Use heuristics to detect param types:
- Forms with `type=password` -> AUTH
- `/api` + `Content-Type: application/json` -> JSON
- `/graphql` -> introspection
Provide an interactive CLI editor where the user reviews and accepts generated templates.
### Risk-based priorization & confidence scoring
#### Scoring model
Each finding gets a `confidence`.
#### Risk priorization
`risk = severity_weight * confidence * exposure_factor`.
#### UI output
Provide explainability.

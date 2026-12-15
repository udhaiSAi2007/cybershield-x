# AI analysis boundary

`backend/flask-api/app.py` is the runnable explainability boundary. It only receives normalized, authorized context from the Node API and returns a text explanation. The local deterministic rules remain the source of truth for severity and risk score.

An LLM provider can be added behind the same `/analyze` contract using `LLM_PROVIDER_URL` and `LLM_API_KEY` from the environment. The assistant must remain read-only: it may explain and recommend, but it must not execute scans, mutate incidents, or call arbitrary tools.

"""Service layer: business logic that orchestrates crypto + persistence.

Routers stay thin and HTTP-focused; these modules hold the real work so it can
be reasoned about and tested independently of FastAPI.
"""

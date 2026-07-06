from fastapi import FastAPI
from fastapi.responses import JSONResponse
from pydantic import BaseModel
import jwt  # this is PyJWT

app = FastAPI()

# --- Your assigned fixed values ---
ISSUER = "https://idp.exam.local"
AUDIENCE = "tds-u6hl2mxz.apps.exam.local"

PUBLIC_KEY = """MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA2okOHspNjgA+2rTLbeuY
cxiP/hG8C6Sb9iwg3yiLAA4HCnpITcbWCSelbvbYGuc3EbNy4xFyf5Cbj5DHJMID
EkryOgyd2giIIIBOUBj8S63uGcnRpOBh9NFatfNwheKuzsPuVNldu6A9cNteNpXc
WyJjG2axVfmq7i6SuKr1JoWYG7xTTAvKPujSl4OtsQfO3h5NepzdfXpr28oNnzfW
ed+zclR6BcmNNo/WVfJ4xyCLSf0BCOgdTgW6PdaChd1l9VDetJZVEgC5tkyvXsfI
SI6iyrYbKR0NEBSqq4XkadEjsCs4F1RncsS4LlgniT7GlkL9Mce3b0wGLs9/7ZIX
dQIDAQAB"""


class TokenRequest(BaseModel):
    token: str


@app.post("/verify")
def verify(request: TokenRequest):
    try:
        # jwt.decode does ALL the hard work for us:
        # - checks the RS256 signature against PUBLIC_KEY
        # - checks "exp" is in the future (raises if expired)
        # - checks "aud" matches AUDIENCE (raises if wrong)
        # - checks "iss" matches ISSUER (raises if wrong)
        claims = jwt.decode(
            request.token,
            PUBLIC_KEY,
            algorithms=["RS256"],
            audience=AUDIENCE,
            issuer=ISSUER,
        )

        # If we reach here, every check passed.
        return {
            "valid": True,
            "email": claims.get("email"),
            "sub": claims.get("sub"),
            "aud": claims.get("aud"),
        }

    except jwt.PyJWTError:
        # ANY failure (bad signature, expired, wrong aud, wrong iss,
        # tampered payload, malformed token, etc.) lands here.
        return JSONResponse(status_code=401, content={"valid": False})


@app.get("/")
def root():
    # Just a friendly health-check page, not required by the grader.
    return {"status": "ok"}
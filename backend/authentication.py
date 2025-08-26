
import httpx
from fastapi import Depends, HTTPException, status, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from config import OPENWEBUI_URL, OPENWEBUI_TOKEN

async def get_current_user(request: Request, token: HTTPAuthorizationCredentials = Depends(HTTPBearer())):
    openwebui_url = request.headers.get("X-OpenWebUI-URL") or OPENWEBUI_URL
    if not openwebui_url:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="OpenWebUI URL not provided. Either set OPENWEBUI_URL in your .env file or provide the X-OpenWebUI-URL header.",
        )

    auth_token = token.credentials if token else OPENWEBUI_TOKEN
    if not auth_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication token not provided. Either set OPENWEBUI_TOKEN in your .env file or provide an Authorization header.",
        )

    try:
        async with httpx.AsyncClient() as client:
            headers = {"Authorization": f"Bearer {auth_token}"}
            response = await client.get(f"{openwebui_url}/api/v1/me", headers=headers)

            if response.status_code == 200:
                return response.json()
            else:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid authentication token",
                )
    except httpx.RequestError:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Error connecting to OpenWebUI",
        )

from secrets import compare_digest
from fastapi import Depends, HTTPException
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from .config import settings

basic = HTTPBasic(auto_error=False)

def identity(credentials: HTTPBasicCredentials | None = Depends(basic)) -> dict[str, str]:
    if credentials:
        for name, password, role in ((settings.admin_user, settings.admin_password, "admin"),
                                     (settings.operator_user, settings.operator_password, "operator")):
            if compare_digest(credentials.username.encode(), name.encode()) and compare_digest(credentials.password.encode(), password.encode()):
                return {"name": name, "role": role}
    raise HTTPException(401, "Требуется вход пользователя", headers={"WWW-Authenticate": "Basic"})

def administrator(user: dict = Depends(identity)) -> dict:
    if user["role"] != "admin":
        raise HTTPException(403, "Операция доступна администратору")
    return user

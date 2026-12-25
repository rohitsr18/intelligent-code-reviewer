import logging
from typing import Callable

from fastapi import Depends, HTTPException, status

from app.auth.iap import get_current_user
from app.auth.models import AuthenticatedUser, Role

logger = logging.getLogger(__name__)

ROLE_HIERARCHY = {
    Role.ENGINEER: 1,
    Role.REVIEWER: 2,
    Role.ADMIN: 3,
}


def require_role(min_role: Role) -> Callable:
    async def role_checker(
        user: AuthenticatedUser = Depends(get_current_user),
    ) -> AuthenticatedUser:
        user_level = ROLE_HIERARCHY.get(user.role, 0)
        required_level = ROLE_HIERARCHY.get(min_role, 0)

        if user_level < required_level:
            logger.warning(
                "RBAC denied user_id=%s role=%s required=%s",
                user.user_id,
                user.role.value,
                min_role.value,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Operation requires {min_role.value} privileges",
            )
        return user

    return role_checker


require_admin = require_role(Role.ADMIN)
require_reviewer = require_role(Role.REVIEWER)

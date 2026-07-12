from fastapi import APIRouter, Depends
from api.schemas import CaseCreateRequest, CaseUpdateRequest, CommentCreateRequest
from src.database import User
from src.auth import get_current_user

router = APIRouter(tags=["Case Management"])

@router.get("/cases")
def get_cases(current_user: User = Depends(get_current_user)):
    from api.main import get_cases as get_cases_func
    return get_cases_func(current_user)

@router.get("/cases/{case_id}")
def get_case(case_id: int, current_user: User = Depends(get_current_user)):
    from api.main import get_case as get_case_func
    return get_case_func(case_id, current_user)

@router.post("/cases")
def create_case_route(body: CaseCreateRequest, current_user: User = Depends(get_current_user)):
    from api.main import create_case_route as create_case_func
    return create_case_func(body, current_user)

@router.put("/cases/{case_id}")
def update_case_route(case_id: int, body: CaseUpdateRequest, current_user: User = Depends(get_current_user)):
    from api.main import update_case_route as update_case_func
    return update_case_func(case_id, body, current_user)

@router.post("/cases/{case_id}/comments")
def add_comment_route(case_id: int, body: CommentCreateRequest, current_user: User = Depends(get_current_user)):
    from api.main import add_comment_route as comment_func
    return comment_func(case_id, body, current_user)

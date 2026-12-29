from .copilot import SecurityCopilot

def ask_security_copilot(question: str, db, tenant_id: int = None, user_role: str = "user") -> str:
    copilot = SecurityCopilot(db)
    return copilot.ask(question, tenant_id=tenant_id, user_role=user_role)

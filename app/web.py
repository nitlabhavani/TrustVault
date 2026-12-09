from pathlib import Path
from fastapi.templating import Jinja2Templates

templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))


def _filesize(n):
    n = int(n or 0)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n} B" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


def _dt(v):
    return v.strftime("%Y-%m-%d %H:%M UTC") if v else ""


templates.env.filters["filesize"] = _filesize
templates.env.filters["dt"] = _dt


def page(request, name, auth=None, status=200, **ctx):
    ctx.update(auth=auth, user=auth.user if auth else None,
               unread_count=getattr(auth, "unread_count", 0) if auth else 0,
               csrf=auth.session.csrf if auth else ctx.get("csrf", ""))
    return templates.TemplateResponse(request, name, ctx, status_code=status)

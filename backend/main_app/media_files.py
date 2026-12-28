import logging
from pathlib import Path

from django.conf import settings

logger = logging.getLogger(__name__)


def delete_media_file(name):
    """Delete one uploaded file by its stored name. A missing file is fine.
    Refuses any path outside MEDIA_ROOT. Returns True when a file was deleted."""
    if not name:
        return False
    root = Path(settings.MEDIA_ROOT).resolve()
    path = (root / name).resolve()
    if path == root or not path.is_relative_to(root):
        logger.warning("Refusing to delete %s: it is outside MEDIA_ROOT", name)
        return False
    try:
        path.unlink()
    except FileNotFoundError:
        return False
    except OSError:
        logger.exception("Could not delete %s", name)
        return False
    return True

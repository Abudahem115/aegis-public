"""Allow ``python -m local.cli`` to behave like the installed command."""

from .main import main

raise SystemExit(main())

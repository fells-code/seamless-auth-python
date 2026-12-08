"""Django app config. Add ``"seamless_auth"`` to ``INSTALLED_APPS`` so a bad
``SEAMLESS_AUTH`` or ``SEAMLESS_RESOURCE_SERVER`` stops the process at startup,
rather than answering every request 500."""

from __future__ import annotations

from django.apps import AppConfig
from django.conf import settings
from django.core.exceptions import ImproperlyConfigured


class SeamlessAuthConfig(AppConfig):
    name = "seamless_auth"
    verbose_name = "Seamless Auth"

    def ready(self) -> None:
        from .django import get_adapter, get_resource_server  # noqa: PLC0415

        for setting, build in (
            ("SEAMLESS_AUTH", get_adapter),
            ("SEAMLESS_RESOURCE_SERVER", get_resource_server),
        ):
            if not getattr(settings, setting, None):
                continue
            try:
                build()
            except (ImportError, TypeError, ValueError) as err:
                raise ImproperlyConfigured(f"{setting}: {err}") from err

"""sigmatrans: compile Sigma detection rules into SPL, KQL, Dynatrace DQL, and Elasticsearch."""
from .rule import load_rule, SigmaRule
from .translate import translate, BACKENDS
__all__ = ["load_rule", "SigmaRule", "translate", "BACKENDS"]
__version__ = "0.2.0"

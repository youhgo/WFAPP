from typing import Type, Dict

PIPELINE_REGISTRY: Dict[str, Type["BaseArtefactPipeline"]] = {}


def register_pipeline(name: str):
    """
    Decorator to automatically register a LAPP pipeline.

    :param name: The pipeline configuration name (e.g., 'bodyfile', 'uac_process').
                 Must match the key used in parser_config.json.
    """
    def decorator(cls):
        if name in PIPELINE_REGISTRY:
            raise ValueError(f"A pipeline with the name '{name}' is already registered ({PIPELINE_REGISTRY[name]}).")
        cls.__pipeline_name__ = name
        PIPELINE_REGISTRY[name] = cls
        return cls

    return decorator

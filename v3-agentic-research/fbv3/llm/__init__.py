"""The only way to a model.

Every agent session goes through ``pool.AgentPool``. ``routing.BACKENDS`` holds the
ways to reach a model, and only the file of a backend knows how that one is called:

* ``cloud.py``        a paid cloud API, through LiteLLM, always with prompt caching;
* ``claude_code.py``  the ``claude`` program, on its subscription or on a local model;
* ``codex.py``        the ``codex`` program, on its subscription;
* ``local.py``        a model server on this machine.

The cloud and the local model are driven by FBv3's own agent program, ``own_agent.py``.
"""

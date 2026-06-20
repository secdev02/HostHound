# Python analyzer modules

Each `.py` file in this directory is loaded by the Python Flask server at startup.

Required shape:

```python
MODULE = {"name": "builtin.my_check", "kind": "analyzer", "version": "1.0.0", "description": "..."}

def analyze(ctx):
    ...
```

Use `--plugin-dir` to load external/community modules without placing them in this built-in directory.

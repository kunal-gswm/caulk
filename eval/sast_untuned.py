"""Untuned Python SAST benchmark: 20 new positive cases + 10 negative controls.

Committed prior to running Caulk, Bandit, or Semgrep against these cases.
"""

from __future__ import annotations

POSITIVE_CASES: dict[str, str] = {
    "pos_01_os_popen_param.py": (
        "import os\ndef read_cmd(target: str) -> str:\n"
        "    return os.popen('cat ' + target).read()\n"
    ),
    "pos_02_subproc_run_shell_param.py": (
        "import subprocess\ndef run_cmd(arg: str) -> int:\n"
        "    return subprocess.run(f'ls {arg}', shell=True).returncode\n"
    ),
    "pos_03_subproc_popen_shell_param.py": (
        "import subprocess\ndef spawn(arg: str):\n"
        "    return subprocess.Popen('echo ' + arg, shell=True)\n"
    ),
    "pos_04_subproc_call_shell_param.py": (
        "import subprocess\ndef invoke(arg: str) -> int:\n"
        "    return subprocess.call('id {}'.format(arg), shell=True)\n"
    ),
    "pos_05_subproc_check_call_shell_param.py": (
        "import subprocess\ndef check(arg: str) -> int:\n"
        "    return subprocess.check_call('stat %s' % arg, shell=True)\n"
    ),
    "pos_06_subproc_getoutput_param.py": (
        "import subprocess\ndef out(path: str) -> str:\n"
        "    return subprocess.getoutput(f'wc -l {path}')\n"
    ),
    "pos_07_pickle_load_file_param.py": (
        "import pickle\ndef load_obj(fh):\n    return pickle.load(fh)\n"
    ),
    "pos_08_pickle_loads_flask_req.py": (
        "import pickle\nfrom flask import Flask, request\napp = Flask(__name__)\n"
        "@app.route('/p')\ndef ep():\n    return pickle.loads(request.data)\n"
    ),
    "pos_09_marshal_loads_param.py": (
        "import marshal\ndef decode_code(buf: bytes):\n    return marshal.loads(buf)\n"
    ),
    "pos_10_marshal_load_file_param.py": (
        "import marshal\ndef decode_file(fh):\n    return marshal.load(fh)\n"
    ),
    "pos_11_yaml_fullloader.py": (
        "import yaml\ndef parse_cfg(raw: str):\n    return yaml.load(raw, Loader=yaml.FullLoader)\n"
    ),
    "pos_12_yaml_default_loader.py": (
        "import yaml\ndef parse_default(raw: str):\n    return yaml.load(raw)\n"
    ),
    "pos_13_eval_param.py": ("def calc(expr: str):\n    return eval(expr)\n"),
    "pos_14_exec_param.py": ("def run_script(code_str: str) -> None:\n    exec(code_str)\n"),
    "pos_15_executemany_fstring.py": (
        "import sqlite3\ndef bulk(table: str, rows: list[tuple[str]]) -> None:\n"
        "    conn = sqlite3.connect(':memory:')\n"
        "    conn.executemany(f'INSERT INTO {table} VALUES (?)', rows)\n"
    ),
    "pos_16_django_raw_fstring.py": (
        "def find_users(User, uid: str):\n"
        "    return list(User.objects.raw(f'SELECT * FROM auth_user WHERE id = {uid}'))\n"
    ),
    "pos_17_executescript_fstring.py": (
        "import sqlite3\ndef wipe(uid: str) -> None:\n"
        "    conn = sqlite3.connect(':memory:')\n"
        "    conn.executescript(f'DELETE FROM items WHERE owner = {uid};')\n"
    ),
    "pos_18_execute_concat_param.py": (
        "import sqlite3\ndef lookup(name: str):\n"
        "    conn = sqlite3.connect(':memory:')\n"
        "    return conn.execute('SELECT * FROM users WHERE name = ' + name).fetchall()\n"
    ),
    "pos_19_subproc_run_flask_req.py": (
        "import subprocess\nfrom flask import Flask, request\napp = Flask(__name__)\n"
        "@app.route('/echo')\ndef ep():\n"
        "    msg = request.args.get('msg', '')\n"
        "    return subprocess.run(f'echo {msg}', shell=True).returncode\n"
    ),
    "pos_20_os_system_flask_req.py": (
        "import os\nfrom flask import Flask, request\napp = Flask(__name__)\n"
        "@app.route('/cmd')\ndef ep():\n"
        "    cmd = request.args.get('cmd', 'id')\n"
        "    return str(os.system(cmd))\n"
    ),
}

NEGATIVE_CONTROLS: dict[str, str] = {
    "neg_01_const_os_system.py": (
        "import os\ndef status() -> int:\n    return os.system('ls -la')\n"
    ),
    "neg_02_subproc_list_no_shell.py": (
        "import subprocess\ndef greet(name: str) -> int:\n"
        "    return subprocess.run(['echo', name]).returncode\n"
    ),
    "neg_03_subproc_shlex_quote.py": (
        "import shlex, subprocess\ndef ping(host: str) -> int:\n"
        "    return subprocess.run('ping -c 1 ' + shlex.quote(host), shell=True).returncode\n"
    ),
    "neg_04_os_system_shlex_quote.py": (
        "import os, shlex\ndef echo(msg: str) -> int:\n"
        "    return os.system(f'echo {shlex.quote(msg)}')\n"
    ),
    "neg_05_param_sql_execute.py": (
        "import sqlite3\ndef find(uid: str):\n"
        "    conn = sqlite3.connect(':memory:')\n"
        "    return conn.execute('SELECT * FROM users WHERE id = ?', (uid,)).fetchall()\n"
    ),
    "neg_06_param_sql_executemany.py": (
        "import sqlite3\ndef bulk(rows: list[tuple[str]]) -> None:\n"
        "    conn = sqlite3.connect(':memory:')\n"
        "    conn.executemany('INSERT INTO items VALUES (?)', rows)\n"
    ),
    "neg_07_yaml_safe_load.py": (
        "import yaml\ndef parse_safe(raw: str):\n    return yaml.safe_load(raw)\n"
    ),
    "neg_08_yaml_safeloader.py": (
        "import yaml\ndef parse_loader(raw: str):\n"
        "    return yaml.load(raw, Loader=yaml.SafeLoader)\n"
    ),
    "neg_09_json_loads.py": (
        "import json\ndef parse_json(raw: str):\n    return json.loads(raw)\n"
    ),
    "neg_10_pickle_literal_bytes.py": (
        "import pickle\ndef load_const():\n    return pickle.loads(b'\\x80\\x04N.')\n"
    ),
}

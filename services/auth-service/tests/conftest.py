import os
import secrets
import sys
from pathlib import Path

# el paquete `app` es el de este servicio
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
# secreto distinto en cada ejecución: nunca queda escrito en el repo
os.environ.setdefault("JWT_SECRET", secrets.token_hex(32))

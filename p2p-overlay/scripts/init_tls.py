"""Подготовить сертификаты всей группы до запуска узлов."""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from overlay.config import load_config
from overlay.security.pki import prepare_group
from overlay.security.tls import TLSContexts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("configs", nargs="+", help="пути к TOML всех участников")
    parser.add_argument("--renew", action="store_true",
                        help="сменить корень доверия и сертификаты, сохранив identity.key")
    args = parser.parse_args()
    configs = [load_config(path) for path in args.configs]
    prepare_group(configs, renew=args.renew)
    for cfg in configs:
        ctx = TLSContexts(cfg)
        print(f"{cfg.name}  {cfg.host}:{cfg.port}  NodeID={ctx.local.node_id.hex()}")


if __name__ == "__main__":
    main()

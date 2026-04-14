"""operator/tunnel_manager/factory.py — Mode-based tunnel manager selector"""
from config.settings import get_settings


def get_tunnel_manager():
    """
    Returns the correct tunnel manager based on DEPLOYMENT_MODE:
      cloud → DigitalOcean / Vultr / Linode ephemeral VMs
      htb   → Proxmox VMs + OpenVPN tun0 routing to 10.129.x.x
      local → Proxmox VMs + NAT routing to 192.168.0.x LAN
    """
    settings = get_settings()
    mode = settings.deployment_mode.lower()

    if mode == "cloud":
        from .cloud_manager import CloudTunnelManager
        return CloudTunnelManager()

    elif mode == "htb":
        from .htb_manager import HTBTunnelManager
        return HTBTunnelManager()

    elif mode == "local":
        from .local_manager import LocalTunnelManager
        return LocalTunnelManager()

    else:
        raise ValueError(
            f"Unknown DEPLOYMENT_MODE: '{mode}'. "
            "Valid options: 'cloud', 'htb', 'local'"
        )

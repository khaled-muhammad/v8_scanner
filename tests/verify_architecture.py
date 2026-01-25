
import sys
import os
import asyncio
import logging
from pathlib import Path

# Setup path
sys.path.insert(0, str(Path.cwd()))

async def main():
    print("="*60)
    print("ARCHITECTURAL INTEGRITY VERIFICATION")
    print("="*60)
    
    # 1. Verify Physical Deletion
    # ----------------------------------------------------------------
    legacy_file = Path("src/core/evasion/revolutionary_orchestrator.py")
    if legacy_file.exists():
        print(f"❌ FAIL: Legacy file still exists at {legacy_file}")
        sys.exit(1)
    print(f"✅ PASS: Legacy file {legacy_file} is physically deleted.")

    # 2. Verify Alias Mapping
    # ----------------------------------------------------------------
    try:
        from src.core.evasion import RevolutionaryOrchestrator, EvasionPipeline
        
        if RevolutionaryOrchestrator is EvasionPipeline:
            print(f"✅ PASS: RevolutionaryOrchestrator IS EvasionPipeline (Alias confirmed).")
        else:
            print(f"❌ FAIL: RevolutionaryOrchestrator is {type(RevolutionaryOrchestrator)}, expected EvasionPipeline.")
            sys.exit(1)
            
    except ImportError as e:
        print(f"❌ FAIL: Import error: {e}")
        sys.exit(1)

    # 3. Verify Middleware Integrity (Functionality Check)
    # ----------------------------------------------------------------
    try:
        import httpx
        client = httpx.AsyncClient()
        
        # Instantiate Pipeline (via alias)
        pipeline = RevolutionaryOrchestrator(client)
        
        # Check components
        middlewares = pipeline._middlewares
        middleware_types = [type(m).__name__ for m in middlewares]
        
        expected = [
            'WAFDetectionMiddleware', 
            'StrategySelectionMiddleware', 
            'PayloadTransformMiddleware', 
            'RequestExecutionMiddleware'
        ]
        
        missing = [Ex for Ex in expected if Ex not in middleware_types]
        
        if not missing:
            print(f"✅ PASS: All Middleware loaded successfully: {middleware_types}")
        else:
            print(f"❌ FAIL: Missing middleware: {missing}")
            sys.exit(1)
            
        # Verify component lazy loading
        # Check WAF
        print("   -> Verifying Internal Components...")
        waf_mw = next(m for m in middlewares if m.stage.value == 'waf_detection')
        if waf_mw.enabled:
            print("      - WAF Detection: ENABLED")
        
        # Check RL
        rl_mw = next(m for m in middlewares if m.stage.value == 'strategy_selection')
        if rl_mw.enabled:
            print("      - Strategy Selection: ENABLED")
            
    except Exception as e:
        print(f"❌ FAIL: Functionality check failed: {e}")
        sys.exit(1)
        
    # 4. Verify Factory Pattern
    # ----------------------------------------------------------------
    try:
        from src.core.evasion import get_orchestrator
        orch = get_orchestrator(client)
        if isinstance(orch, EvasionPipeline):
            print(f"✅ PASS: Factory get_orchestrator() returns EvasionPipeline.")
        else:
            print(f"❌ FAIL: Factory returned {type(orch)}")
            sys.exit(1)
            
    except Exception as e:
        print(f"❌ FAIL: Factory check failed: {e}")
        sys.exit(1)

    print("\n" + "="*60)
    print("🏆 SYSTEM VERIFIED: CLEAN & FUNCTIONAL")
    print("="*60)
    await client.aclose()

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass

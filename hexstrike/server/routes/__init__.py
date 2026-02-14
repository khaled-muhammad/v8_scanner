# HexStrike AI - Routes Package
"""Flask Blueprint registration for all API routes."""


def register_all_blueprints(app):
    """Register all route blueprints with the Flask app."""
    from hexstrike.server.routes.core import core_bp
    from hexstrike.server.routes.processes import processes_bp
    from hexstrike.server.routes.intelligence import intelligence_bp
    from hexstrike.server.routes.tools import tools_bp
    from hexstrike.server.routes.bug_bounty import bug_bounty_bp
    from hexstrike.server.routes.visual import visual_bp
    from hexstrike.server.routes.error_handling import error_handling_bp
    from hexstrike.server.routes.cve import cve_bp
    from hexstrike.server.routes.ai import ai_bp
    from hexstrike.server.routes.vuln_intel import vuln_intel_bp
    from hexstrike.server.routes.process_mgmt import process_bp

    # Core routes (already have full paths in decorators)
    app.register_blueprint(core_bp)
    # Error handling routes (already have full paths in decorators)
    app.register_blueprint(error_handling_bp)

    # Routes with URL prefixes to match original API paths
    app.register_blueprint(processes_bp, url_prefix='/api/processes')
    app.register_blueprint(intelligence_bp, url_prefix='/api/intelligence')
    app.register_blueprint(tools_bp, url_prefix='/api/tools')
    app.register_blueprint(bug_bounty_bp, url_prefix='/api/bugbounty')
    app.register_blueprint(visual_bp, url_prefix='/api/visual')
    app.register_blueprint(cve_bp, url_prefix='/api/vuln-intel')

    # Additional route groups
    app.register_blueprint(ai_bp, url_prefix='/api/ai')
    app.register_blueprint(vuln_intel_bp)
    app.register_blueprint(process_bp, url_prefix='/api/process')

    # V-8 native scanning engine routes
    from hexstrike.server.routes.v8_native import v8_native_bp
    app.register_blueprint(v8_native_bp)

    # V-8 AI Brain routes
    from hexstrike.server.routes.v8_ai import v8_ai_bp
    app.register_blueprint(v8_ai_bp)

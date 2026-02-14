# HexStrike AI - Process management routes
"""Flask blueprint for enhanced process pool, async execution, cache, and health."""

from flask import Blueprint, jsonify, request
from datetime import datetime
from hexstrike.server.config import logger
from hexstrike.server.process_manager import EnhancedProcessManager

process_bp = Blueprint('process_mgmt', __name__)
enhanced_process_manager = EnhancedProcessManager()


@process_bp.route("/execute-async", methods=["POST"])
def execute_async():
    """Execute command asynchronously; returns task_id."""
    try:
        params = request.json or {}
        command = params.get("command", "")
        context = params.get("context") or {}

        if not command:
            logger.warning("⚠️  execute-async requires command")
            return jsonify({
                "success": False,
                "error": "command is required",
                "timestamp": datetime.utcnow().isoformat()
            }), 400

        task_id = enhanced_process_manager.execute_command_async(command, context)
        logger.info(f"📋 Async task submitted: {task_id}")

        return jsonify({
            "success": True,
            "task_id": task_id,
            "message": "Command submitted for async execution",
            "timestamp": datetime.utcnow().isoformat()
        })
    except Exception as e:
        logger.error(f"💥 Error in execute-async: {str(e)}")
        return jsonify({
            "success": False,
            "error": str(e),
            "timestamp": datetime.utcnow().isoformat()
        }), 500


@process_bp.route("/get-task-result/<task_id>", methods=["GET"])
def get_task_result(task_id):
    """Get async task result by task_id."""
    try:
        result = enhanced_process_manager.get_task_result(task_id)
        return jsonify({
            "success": True,
            "task_id": task_id,
            "status": result.get("status", "unknown"),
            "result": result.get("result"),
            "execution_time": result.get("execution_time"),
            "timestamp": datetime.utcnow().isoformat()
        })
    except Exception as e:
        logger.error(f"💥 Error getting task result {task_id}: {str(e)}")
        return jsonify({
            "success": False,
            "error": str(e),
            "task_id": task_id,
            "timestamp": datetime.utcnow().isoformat()
        }), 500


@process_bp.route("/pool-stats", methods=["GET"])
def pool_stats():
    """Get process pool statistics."""
    try:
        stats = enhanced_process_manager.process_pool.get_pool_stats()
        logger.info("📊 Pool stats requested")
        return jsonify({
            "success": True,
            "pool_stats": stats,
            "timestamp": datetime.utcnow().isoformat()
        })
    except Exception as e:
        logger.error(f"💥 Error in pool-stats: {str(e)}")
        return jsonify({
            "success": False,
            "error": str(e),
            "timestamp": datetime.utcnow().isoformat()
        }), 500


@process_bp.route("/cache-stats", methods=["GET"])
def cache_stats():
    """Get cache statistics."""
    try:
        stats = enhanced_process_manager.cache.get_stats()
        return jsonify({
            "success": True,
            "cache_stats": stats,
            "timestamp": datetime.utcnow().isoformat()
        })
    except Exception as e:
        logger.error(f"💥 Error in cache-stats: {str(e)}")
        return jsonify({
            "success": False,
            "error": str(e),
            "timestamp": datetime.utcnow().isoformat()
        }), 500


@process_bp.route("/clear-cache", methods=["POST"])
def clear_cache():
    """Clear the process manager cache."""
    try:
        enhanced_process_manager.cache.clear()
        logger.info("🧹 Process manager cache cleared")
        return jsonify({
            "success": True,
            "message": "Cache cleared",
            "timestamp": datetime.utcnow().isoformat()
        })
    except Exception as e:
        logger.error(f"💥 Error in clear-cache: {str(e)}")
        return jsonify({
            "success": False,
            "error": str(e),
            "timestamp": datetime.utcnow().isoformat()
        }), 500


@process_bp.route("/resource-usage", methods=["GET"])
def resource_usage():
    """Get current resource usage."""
    try:
        usage = enhanced_process_manager.resource_monitor.get_current_usage()
        return jsonify({
            "success": True,
            "resource_usage": usage,
            "timestamp": datetime.utcnow().isoformat()
        })
    except Exception as e:
        logger.error(f"💥 Error in resource-usage: {str(e)}")
        return jsonify({
            "success": False,
            "error": str(e),
            "timestamp": datetime.utcnow().isoformat()
        }), 500


@process_bp.route("/performance-dashboard", methods=["GET"])
def performance_dashboard():
    """Get performance dashboard summary."""
    try:
        summary = enhanced_process_manager.performance_dashboard.get_summary()
        return jsonify({
            "success": True,
            "performance_dashboard": summary,
            "timestamp": datetime.utcnow().isoformat()
        })
    except Exception as e:
        logger.error(f"💥 Error in performance-dashboard: {str(e)}")
        return jsonify({
            "success": False,
            "error": str(e),
            "timestamp": datetime.utcnow().isoformat()
        }), 500


@process_bp.route("/terminate-gracefully/<int:pid>", methods=["POST"])
def terminate_gracefully(pid):
    """Terminate process gracefully by PID."""
    try:
        params = request.json or {}
        timeout = params.get("timeout", 30)
        success = enhanced_process_manager.terminate_process_gracefully(pid, timeout=timeout)
        if success:
            logger.info(f"✅ Process {pid} terminated gracefully")
        else:
            logger.warning(f"⚠️  Process {pid} not found or already exited")
        return jsonify({
            "success": success,
            "pid": pid,
            "message": f"Process {pid} terminated gracefully" if success else f"Process {pid} not found or already exited",
            "timestamp": datetime.utcnow().isoformat()
        })
    except Exception as e:
        logger.error(f"💥 Error terminating process {pid}: {str(e)}")
        return jsonify({
            "success": False,
            "error": str(e),
            "pid": pid,
            "timestamp": datetime.utcnow().isoformat()
        }), 500


@process_bp.route("/auto-scaling", methods=["POST"])
def auto_scaling():
    """Configure auto-scaling (enable/disable and resource thresholds)."""
    try:
        params = request.json or {}
        enabled = params.get("enabled")
        thresholds = params.get("resource_thresholds") or {}

        if enabled is not None:
            enhanced_process_manager.auto_scaling_enabled = bool(enabled)
            logger.info(f"📈 Auto-scaling enabled={enhanced_process_manager.auto_scaling_enabled}")

        if thresholds:
            for k, v in thresholds.items():
                if k in enhanced_process_manager.resource_thresholds and v is not None:
                    enhanced_process_manager.resource_thresholds[k] = float(v)
            logger.info("📈 Resource thresholds updated")

        return jsonify({
            "success": True,
            "auto_scaling_enabled": enhanced_process_manager.auto_scaling_enabled,
            "resource_thresholds": enhanced_process_manager.resource_thresholds,
            "timestamp": datetime.utcnow().isoformat()
        })
    except Exception as e:
        logger.error(f"💥 Error in auto-scaling: {str(e)}")
        return jsonify({
            "success": False,
            "error": str(e),
            "timestamp": datetime.utcnow().isoformat()
        }), 500


@process_bp.route("/scale-pool", methods=["POST"])
def scale_pool():
    """Manual pool scaling: up or down by 1 (or specified count)."""
    try:
        params = request.json or {}
        direction = (params.get("direction") or "up").lower()
        count = max(1, int(params.get("count", 1)))

        pool = enhanced_process_manager.process_pool
        stats = pool.get_pool_stats()
        active = stats.get("active_workers", 0)

        if direction in ("up", "scale_up"):
            pool._scale_up(count)
            logger.info(f"📈 Pool scaled up by {count} (workers ~{active + count})")
            return jsonify({
                "success": True,
                "action": "scale_up",
                "count": count,
                "message": f"Scaled up by {count}",
                "timestamp": datetime.utcnow().isoformat()
            })
        else:
            down_count = min(count, max(0, active - pool.min_workers))
            if down_count > 0:
                pool._scale_down(down_count)
            logger.info(f"📉 Pool scaled down by {down_count}")
            return jsonify({
                "success": True,
                "action": "scale_down",
                "count": down_count,
                "message": f"Scaled down by {down_count}",
                "timestamp": datetime.utcnow().isoformat()
            })
    except Exception as e:
        logger.error(f"💥 Error in scale-pool: {str(e)}")
        return jsonify({
            "success": False,
            "error": str(e),
            "timestamp": datetime.utcnow().isoformat()
        }), 500


@process_bp.route("/health-check", methods=["GET"])
def health_check():
    """Comprehensive health check with scoring."""
    try:
        stats = enhanced_process_manager.get_comprehensive_stats()
        pool_stats = stats.get("process_pool", {})
        cache_stats = stats.get("cache", {})
        resource = stats.get("resource_usage", {})
        perf = stats.get("performance_dashboard", {})

        score = 100.0
        checks = []

        # Pool health
        active_workers = pool_stats.get("active_workers", 0)
        min_workers = pool_stats.get("min_workers", 0)
        if active_workers >= min_workers:
            checks.append({"name": "pool_workers", "status": "ok", "detail": f"{active_workers} workers"})
        else:
            score -= 20
            checks.append({"name": "pool_workers", "status": "degraded", "detail": f"Only {active_workers} workers"})

        # Cache health
        hit_rate = cache_stats.get("hit_rate", 0)
        if hit_rate >= 0:
            checks.append({"name": "cache", "status": "ok", "detail": f"hit_rate={hit_rate:.1f}%"})
        else:
            checks.append({"name": "cache", "status": "ok", "detail": "no data"})

        # Resource health
        cpu = resource.get("cpu_percent", 0)
        mem = resource.get("memory_percent", 0)
        if cpu < 90 and mem < 90:
            checks.append({"name": "resources", "status": "ok", "detail": f"cpu={cpu:.1f}% mem={mem:.1f}%"})
        else:
            score -= 15
            checks.append({"name": "resources", "status": "degraded", "detail": f"cpu={cpu:.1f}% mem={mem:.1f}%"})

        # Performance
        success_rate = perf.get("success_rate", 100)
        if success_rate >= 80:
            checks.append({"name": "performance", "status": "ok", "detail": f"success_rate={success_rate:.1f}%"})
        else:
            score -= 10
            checks.append({"name": "performance", "status": "degraded", "detail": f"success_rate={success_rate:.1f}%"})

        score = max(0, min(100, score))
        overall = "healthy" if score >= 80 else "degraded" if score >= 50 else "unhealthy"

        logger.info(f"🏥 Health check: score={score} status={overall}")

        return jsonify({
            "success": True,
            "health_score": round(score, 1),
            "status": overall,
            "checks": checks,
            "summary": {
                "pool": pool_stats,
                "cache": cache_stats,
                "resource_usage": resource,
                "performance": perf
            },
            "timestamp": datetime.utcnow().isoformat()
        })
    except Exception as e:
        logger.error(f"💥 Error in health-check: {str(e)}")
        return jsonify({
            "success": False,
            "health_score": 0,
            "status": "error",
            "error": str(e),
            "timestamp": datetime.utcnow().isoformat()
        }), 500

// PM2: `pm2 start deploy/ecosystem.config.cjs` from backend/. Secrets stay in backend/.env (read by --env-file).
// Sized for a ~1 GB VM: one process (rate limits are in-memory, so never cluster mode), restarted if it ever bloats.
module.exports = {
  apps: [{
    name: 'vco-api',
    cwd: __dirname + '/..',
    script: 'src/server.js',
    node_args: '--env-file=.env --max-old-space-size=192',
    instances: 1,
    exec_mode: 'fork',
    max_memory_restart: '250M',
    kill_timeout: 12000, // server drains in-flight requests for up to 10 s on SIGINT
    restart_delay: 2000,
    max_restarts: 20,
    time: true,
  }],
}

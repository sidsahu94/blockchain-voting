// backend/ecosystem.config.cjs
module.exports = {
  apps: [
    {
      name: 'securechain-api-gateway',
      script: './src/server.js',
      instances: 'max', // 🛠️ FIX: API Gateway can scale infinitely (Stateless)
      exec_mode: 'cluster', 
      watch: false, 
      max_memory_restart: '1G',
      env: {
        NODE_ENV: 'development',
        PORT: 4000
      },
      env_production: {
        NODE_ENV: 'production',
        PORT: 4000
      },
      kill_timeout: 5000,
      wait_ready: true,
      listen_timeout: 10000,
      error_file: './logs/api-error.log',
      out_file: './logs/api-out.log',
      merge_logs: true,
      time: true
    },
    {
      name: 'securechain-zk-prover',
      script: './src/workers/vote.processor.js',
      instances: 2, // Dedicated CPU threads for RabbitMQ verification
      exec_mode: 'cluster',
      watch: false,
      max_memory_restart: '1G',
      env: { NODE_ENV: 'development' },
      env_production: { NODE_ENV: 'production' },
      error_file: './logs/prover-error.log',
      out_file: './logs/prover-out.log',
      merge_logs: true,
      time: true
    },
    {
      name: 'securechain-consensus',
      script: './src/workers/consensus.worker.js',
      instances: 1, // 🛠️ FIX: MUST BE 1. Singleton pattern prevents PBFT split-brain.
      exec_mode: 'fork', // Fork mode for singletons
      watch: false,
      max_memory_restart: '2G', // Give consensus engine more breathing room
      env: { NODE_ENV: 'development' },
      env_production: { NODE_ENV: 'production' },
      error_file: './logs/consensus-error.log',
      out_file: './logs/consensus-out.log',
      merge_logs: true,
      time: true
    }
  ],
};
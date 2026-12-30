// backend/ecosystem.config.js
module.exports = {
  apps: [
    {
      name: 'securechain-api-gateway',
      script: './src/server.js',
      instances: 'max', 
      exec_mode: 'cluster',
      env: { NODE_ENV: 'development' },
    },
    {
      name: 'securechain-zk-prover',
      script: './src/workers/vote.processor.js',
      instances: 2, 
      exec_mode: 'cluster',
      env: { NODE_ENV: 'development' },
    }
  ],
};
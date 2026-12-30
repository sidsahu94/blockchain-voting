// backend/src/config/database.js
import { Pool } from 'pg';
import { env } from './env.js';

export const pool = new Pool({
  connectionString: env.DATABASE_URL,
  ssl: env.NODE_ENV === 'production'
    ? { rejectUnauthorized: process.env.DB_SSL_REJECT_UNAUTHORIZED !== 'false' }
    : false,
  max: 20,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 5000
});

pool.on('error', (err) => {
  console.error('🚨 PostgreSQL Unexpected Client Error:', err.message);
});

const sleep = (ms) => new Promise(resolve => setTimeout(resolve, ms));

export const initDatabase = async (retries = 5, delay = 2000) => {
  for (let i = 0; i < retries; i++) {
    try {
      console.log(`Attempting PostgreSQL Connection (Attempt ${i + 1}/${retries})...`);
      const client = await pool.connect();
      
      await client.query(`
        CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

        CREATE TABLE IF NOT EXISTS users (
          id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
          full_name VARCHAR(255) NOT NULL,
          email VARCHAR(255) UNIQUE NOT NULL,
          password_hash VARCHAR(255) NOT NULL,
          public_key TEXT NOT NULL,
          profile_picture TEXT,
          role VARCHAR(50) DEFAULT 'voter',
          sponsor_id UUID REFERENCES users(id) ON DELETE SET NULL,
          security_stamp UUID DEFAULT uuid_generate_v4(),
          created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS elections (
          id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
          title VARCHAR(255) NOT NULL,
          election_type VARCHAR(50) DEFAULT 'STANDARD',
          candidates JSONB NOT NULL,
          status VARCHAR(50) DEFAULT 'ACTIVE',
          region VARCHAR(100) DEFAULT 'GLOBAL',
          homomorphic_pub_key TEXT,
          final_tally TEXT,
          created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
        );

        -- Ensure final_tally column exists on existing elections table
        ALTER TABLE elections ADD COLUMN IF NOT EXISTS final_tally TEXT;

        CREATE TABLE IF NOT EXISTS voter_receipts (
          id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
          election_id UUID REFERENCES elections(id) ON DELETE CASCADE,
          voter_id UUID REFERENCES users(id) ON DELETE CASCADE,
          created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
          UNIQUE(election_id, voter_id)
        );

        CREATE TABLE IF NOT EXISTS votes (
          id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
          election_id UUID REFERENCES elections(id) ON DELETE CASCADE,
          candidate VARCHAR(255) NOT NULL,
          signature TEXT NOT NULL,
          status VARCHAR(50) DEFAULT 'PENDING',
          block_index INTEGER,
          nullifier_hash TEXT UNIQUE,
          created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS blocks (
          index INTEGER PRIMARY KEY,
          timestamp BIGINT NOT NULL,
          merkle_root VARCHAR(64) NOT NULL,
          previous_hash VARCHAR(64) NOT NULL,
          hash VARCHAR(64) NOT NULL,
          nonce INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS voter_reviews (
          id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
          candidate_name VARCHAR(255) NOT NULL,
          voter_id UUID REFERENCES users(id) ON DELETE CASCADE,
          review_text TEXT NOT NULL,
          proof_url TEXT,
          is_verified BOOLEAN DEFAULT FALSE,
          created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS audit_logs (
          id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
          user_id UUID REFERENCES users(id) ON DELETE CASCADE,
          event_type VARCHAR(100) NOT NULL,
          ip_address VARCHAR(45),
          user_agent TEXT,
          created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
        );
        
        CREATE TABLE IF NOT EXISTS consumed_tokens (
          token_hash VARCHAR(64) PRIMARY KEY,
          consumed_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS key_fragments (
          id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
          guardian_id VARCHAR(255) NOT NULL,
          voter_id UUID REFERENCES users(id) ON DELETE CASCADE,
          fragment_data TEXT NOT NULL,
          created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
          UNIQUE(voter_id, guardian_id)
        );

        -- Performance & Security Indexes
        CREATE INDEX IF NOT EXISTS idx_votes_status ON votes(status);
        CREATE INDEX IF NOT EXISTS idx_votes_status_created ON votes(status, created_at);
        CREATE INDEX IF NOT EXISTS idx_votes_election ON votes(election_id);
        CREATE INDEX IF NOT EXISTS idx_votes_nullifier ON votes(nullifier_hash);
        CREATE INDEX IF NOT EXISTS idx_voter_reviews_candidate ON voter_reviews(candidate_name);
        CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
        CREATE INDEX IF NOT EXISTS idx_users_sponsor ON users(sponsor_id);
        CREATE INDEX IF NOT EXISTS idx_audit_logs_user_created ON audit_logs(user_id, created_at DESC);
      `);
      
      client.release();
      console.log('Database schema synchronized with Cryptographic Web of Trust (WoT) constraints');
      return true;
    } catch (err) {
      console.error(`DB Connection Failed: ${err.message}`);
      if (i < retries - 1) {
        console.log(`Waiting ${delay / 1000}s before retrying...`);
        await sleep(delay);
      } else {
        console.warn('Could not connect to PostgreSQL. Running in offline/resilient mode.');
        return false;
      }
    }
  }
};
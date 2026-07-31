-- Supabase Database Schema for AI Phishing Detection Platform
-- Run this in Supabase SQL Editor to create the required tables

-- Users table
CREATE TABLE IF NOT EXISTS url_detector_users (
    id SERIAL PRIMARY KEY,
    name VARCHAR(120) NOT NULL,
    email VARCHAR(255) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Create index on email for faster lookups
CREATE INDEX IF NOT EXISTS idx_users_email ON url_detector_users(email);

-- API Keys table
CREATE TABLE IF NOT EXISTS url_detector_api_keys (
    id SERIAL PRIMARY KEY,
    user_id INTEGER REFERENCES url_detector_users(id) ON DELETE CASCADE,
    key_hash VARCHAR(64) UNIQUE NOT NULL,
    key_prefix VARCHAR(24) NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    last_used_at TIMESTAMP WITH TIME ZONE
);

-- Create indexes for faster lookups
CREATE INDEX IF NOT EXISTS idx_api_keys_key_hash ON url_detector_api_keys(key_hash);
CREATE INDEX IF NOT EXISTS idx_api_keys_user_id ON url_detector_api_keys(user_id);

-- Enable Row Level Security (RLS) for security
ALTER TABLE url_detector_users ENABLE ROW LEVEL SECURITY;
ALTER TABLE url_detector_api_keys ENABLE ROW LEVEL SECURITY;

-- RLS Policies (basic - you may want to customize these)
-- Allow users to see their own data
CREATE POLICY "Users can view own data" ON url_detector_users
    FOR SELECT USING (auth.uid()::text = id::text);

CREATE POLICY "Users can view own API keys" ON url_detector_api_keys
    FOR SELECT USING (user_id = auth.uid()::text::integer);

-- Allow service role to manage all data (for backend)
CREATE POLICY "Service role can manage users" ON url_detector_users
    FOR ALL USING (auth.role() = 'service_role');

CREATE POLICY "Service role can manage API keys" ON url_detector_api_keys
    FOR ALL USING (auth.role() = 'service_role');

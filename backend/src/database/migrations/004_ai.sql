-- 004_ai : assistant IA (conversations, garde-fous, coûts)
BEGIN;

CREATE TABLE IF NOT EXISTS ai_conversations (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now(),
  user_id    integer REFERENCES users(id) ON DELETE SET NULL,
  title      text NOT NULL DEFAULT 'Nouvelle conversation',
  context    jsonb NOT NULL DEFAULT '{}'::jsonb
);

CREATE TABLE IF NOT EXISTS ai_messages (
  id              bigserial PRIMARY KEY,
  conversation_id uuid NOT NULL REFERENCES ai_conversations(id) ON DELETE CASCADE,
  at              timestamptz NOT NULL DEFAULT now(),
  role            text NOT NULL CHECK (role IN ('system','user','assistant')),
  content         text NOT NULL,
  model           text NOT NULL DEFAULT '',
  prompt_sha256   char(64),
  response_sha256 char(64),
  tokens_in       integer NOT NULL DEFAULT 0,
  tokens_out      integer NOT NULL DEFAULT 0,
  latency_ms      integer NOT NULL DEFAULT 0,
  blocked         boolean NOT NULL DEFAULT false,
  block_reason    text
);
CREATE INDEX IF NOT EXISTS ai_messages_conv_idx ON ai_messages(conversation_id, at);

CREATE TABLE IF NOT EXISTS ai_feedback (
  id         bigserial PRIMARY KEY,
  message_id bigint NOT NULL REFERENCES ai_messages(id) ON DELETE CASCADE,
  at         timestamptz NOT NULL DEFAULT now(),
  user_id    integer REFERENCES users(id) ON DELETE SET NULL,
  rating     smallint NOT NULL CHECK (rating BETWEEN -1 AND 1),
  comment    text NOT NULL DEFAULT ''
);

COMMIT;

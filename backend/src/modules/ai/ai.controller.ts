import type { Request, Response } from 'express';
import { z } from 'zod';
import * as service from './ai.service.js';

export const schemas = {
  ask: z.object({
    question: z.string().min(3).max(4000),
    conversationId: z.string().uuid().optional(),
  }),
  feedback: z.object({ rating: z.number().int().min(-1).max(1), comment: z.string().max(2000).default('') }),
};

export async function postAsk(req: Request, res: Response): Promise<void> {
  const body = req.body as z.infer<typeof schemas.ask>;
  const answer = await service.ask({
    question: body.question,
    ...(body.conversationId ? { conversationId: body.conversationId } : {}),
    actor: req.user?.email ?? 'system',
    userId: req.user?.id,
  });
  res.json(answer);
}

export async function getConversation(req: Request, res: Response): Promise<void> {
  res.json({ conversationId: req.params['id'], messages: await service.history(req.params['id'] as string) });
}

export async function postFeedback(req: Request, res: Response): Promise<void> {
  const body = req.body as z.infer<typeof schemas.feedback>;
  await service.feedback(Number(req.params['id']), body.rating, body.comment, req.user?.id);
  res.status(204).end();
}

export async function getGuardrails(_req: Request, res: Response): Promise<void> {
  res.json({
    input: ['prompt-injection', 'offensive-request', 'length'],
    output: ['destructive-command', 'account-creation', 'offensive-tool', 'secret-leak'],
    principles: [
      'aucune exécution : le modèle ne déclenche jamais une action sur l’infrastructure',
      'minimisation du contexte : agrégats uniquement, jamais de secret',
      'traçabilité : chaque échange est haché (SHA-256) dans la chaîne d’audit',
    ],
  });
}

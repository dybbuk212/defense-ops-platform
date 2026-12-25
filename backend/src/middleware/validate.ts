/** Validation de corps/paramètres via zod, avec messages en français. */
import type { NextFunction, Request, Response } from 'express';
import type { ZodTypeAny, z } from 'zod';

export function validate<T extends ZodTypeAny>(schema: T, source: 'body' | 'query' | 'params' = 'body') {
  return (req: Request, res: Response, next: NextFunction): void => {
    const parsed = schema.safeParse(req[source]);
    if (!parsed.success) {
      const issues = parsed.error.issues.map((i) => ({ champ: i.path.join('.'), message: i.message }));
      res.status(422).json({ error: 'validation échouée', code: 'VALIDATION', issues });
      return;
    }
    // On remplace la source par la valeur typée/normalisée.
    (req as unknown as Record<string, unknown>)[source] = parsed.data;
    next();
  };
}

export type Infer<T extends ZodTypeAny> = z.infer<T>;

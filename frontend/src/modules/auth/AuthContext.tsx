/**
 * Réexporte le contexte d'authentification pour respecter l'arborescence
 * `modules/auth` du schéma. La logique vit dans `hooks/useAuth` pour être
 * partagée par les composants qui ne dépendent pas du module auth.
 */
export { AuthProvider, useAuth } from '../../hooks/useAuth';

export function getAuthDestination(user) {
  return user?.is_staff ? '/admin' : '/dashboard'
}

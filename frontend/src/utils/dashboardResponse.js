export function isDashboardResponse(data) {
  return Array.isArray(data?.investigations) && Array.isArray(data?.metrics) && Array.isArray(data?.recentActivity)
}

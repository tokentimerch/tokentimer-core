export function rotationDateSourceLabel(dateSource) {
  if (dateSource === "updated_time") return "KV version created";
  if (dateSource === "custom_metadata.last_rotated_at") return "Last recorded rotation";
  return "Source date";
}

export function rotationDeadlineLabel(dateSource) {
  if (dateSource === "updated_time") return "Estimated rotation deadline (last KV update)";
  if (dateSource === "custom_metadata.last_rotated_at") return "Rotation deadline (last recorded rotation)";
  return "Rotation deadline";
}

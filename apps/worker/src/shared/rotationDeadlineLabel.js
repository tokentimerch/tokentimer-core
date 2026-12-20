export function rotationDeadlineLabel(dateSource) {
  if (dateSource === "updated_time") return "Estimated rotation deadline (last KV update)";
  if (dateSource === "custom_metadata.last_rotated_at") return "Rotation deadline (last recorded rotation)";
  return "Rotation deadline";
}

function Resolve-InventoryExportPath([string]$Directory, $Filename, $SnapshotId) {
    $uuid = '[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}'
    if ($Filename -isnot [string] -or $SnapshotId -isnot [string] -or
        $Filename -cnotmatch ('\A' + $uuid + '\.inventory\z') -or
        $Filename -cne ($SnapshotId + '.inventory')) {
        throw 'invalid_export_name'
    }
    Join-Path $Directory $Filename
}

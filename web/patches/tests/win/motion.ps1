# Runs in the b1cv5 RDP session at logon (task b1c-motion): a 1280x720 window repainted ~60 times a second with
# moving gradients and random ellipses (from the 2026-12-10 prototype's motion.ps1).
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
$f = New-Object Windows.Forms.Form
$f.Text = 'motion'; $f.Width = 1280; $f.Height = 720; $f.StartPosition = 'Manual'; $f.Left = 300; $f.Top = 150
$pb = New-Object Windows.Forms.PictureBox; $pb.Dock = 'Fill'; $f.Controls.Add($pb)
$bmp = New-Object Drawing.Bitmap 1264, 681; $g = [Drawing.Graphics]::FromImage($bmp); $pb.Image = $bmp
$rnd = New-Object Random; $script:i = 0
$t = New-Object Windows.Forms.Timer; $t.Interval = 15
$t.Add_Tick({
  $script:i++
  $r = New-Object Drawing.Rectangle 0, 0, 1264, 681
  $c1 = [Drawing.Color]::FromArgb(255, ($script:i * 3) % 256, ($script:i * 5) % 256, ($script:i * 7) % 256)
  $c2 = [Drawing.Color]::FromArgb(255, 255 - ($script:i * 2) % 256, ($script:i * 11) % 256, 128)
  $br = New-Object Drawing.Drawing2D.LinearGradientBrush $r, $c1, $c2, ([single](($script:i * 4) % 360))
  $g.FillRectangle($br, $r); $br.Dispose()
  for ($k = 0; $k -lt 40; $k++) {
    $b = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(255, $rnd.Next(256), $rnd.Next(256), $rnd.Next(256)))
    $g.FillEllipse($b, $rnd.Next(1200), $rnd.Next(640), 20 + $rnd.Next(120), 20 + $rnd.Next(120)); $b.Dispose()
  }
  $pb.Invalidate()
})
$t.Start(); [Windows.Forms.Application]::Run($f)

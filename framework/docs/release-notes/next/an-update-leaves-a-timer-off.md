## Fixed

- **A host timer that was turned off stays off after an update of aweb.** The
  launcher's private `tick-renew` wrote the unit for the new release and loaded
  it, whether or not it had been loaded before, so automations ran again that
  somebody had stopped on purpose. It now leaves the timer on or off as it was,
  and answers which (`active`).

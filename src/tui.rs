use std::{env, io::{IsTerminal, stdout}, time::Duration};

use anyhow::Result;


pub struct Tui {
    interval: Duration,

}


impl Tui {
    pub fn run(&mut self) -> Result<()> {
        // Most tty/ptys are connected to some ANSI-compatible console.
        let is_term = stdout().is_terminal() && env::var("TERM").as_deref() != Ok("dumb");
        let mut stdout = std::io::stdout().lock();
        
        Ok(())
    }
}
using System.Data.SqlClient;
using System.Diagnostics;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers
{
    /// <summary>Items API.</summary>
    [ApiController]
    [Route("api/[controller]")]
    public class ItemsController : ControllerBase
    {
        private readonly ItemRepository _repo = new ItemRepository();

        [HttpGet("search")]
        public IActionResult Search(string q)
        {
            var rows = _repo.Find(q);
            return Ok(rows);
        }

        [HttpGet("safe/{id}")]
        public IActionResult Safe(string id)
        {
            int n = int.Parse(id);
            return Ok(_repo.Find(n.ToString()));
        }

        [Authorize(Roles = "Admin")]
        [HttpPost("ping")]
        public IActionResult Ping([FromForm] string host)
        {
            Process.Start("ping", "-c 1 " + host);
            return Ok();
        }

        [HttpGet("go")]
        public IActionResult Go()
        {
            var next = Request.Query["next"];
            return Redirect(next);
        }
    }

    public class ItemRepository
    {
        public object Find(string term)
        {
            using var conn = new SqlConnection("x");
            var cmd = new SqlCommand("SELECT * FROM Items WHERE Name = '" + term + "'", conn);
            return cmd.ExecuteReader();
        }
    }
}

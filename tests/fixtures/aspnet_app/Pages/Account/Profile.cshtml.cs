using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Shop.Pages.Account
{
    public class ProfileModel : PageModel
    {
        public string Bio { get; set; }

        public void OnGet(string bio)
        {
            Bio = bio;
        }
    }
}
